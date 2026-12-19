package whitelist

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// PROTOTYPE 5A: HELIX-DEADDROP IMAP DRAFTS + IDLE (SWEET 2.0 — ZERO DOMAIN, 0 RUB)
//
// Upgrades SWEET (Zhou et al., NDSS 2013) for modern Russian whitelists (Yandex Mail
// imap.yandex.ru:993 / Mail.ru imap.mail.ru:993):
//   - NEVER sends SMTP email (zero SMTP queue delay, zero spam-filter triggering!).
//   - Uses TWO persistent TLS IMAP4rev1 connections per peer:
//       1) TX connection: `APPEND Drafts` with Base64-encoded encrypted Helix block.
//       2) RX connection: `SELECT Drafts` + RFC 2177 `IDLE` for instant push wakeup (~200-500ms!),
//          followed by `UID SEARCH` / `UID FETCH` + `STORE +FLAGS (\Deleted)` + `EXPUNGE`.
//   - Scoped HMAC-tagged Subject prefix ensures unrelated real emails in Drafts are NEVER touched!
// =============================================================================

type IMAPDeadDropConfig struct {
	ServerAddr  string        // e.g. "imap.yandex.ru:993" or "imap.mail.ru:993"
	Username    string
	Password    string        // App password
	Mailbox     string        // Default "Drafts"
	SessionTag  string        // Shared session namespace (HMAC-derived with PSK)
	PSK         string        // Authenticates mailbox subject tags so strangers cannot inject junk
	IsServer    bool          // false = Client writes C2S / reads S2C; true = inverse
	UseTLS      bool          // true for real port 993; false allowed for local loopback test server
	TLSConfig   *tls.Config
	MaxChunk    int           // Max raw bytes per APPEND message (default 48KB)
	PollBackup  time.Duration // Fallback IDLE break interval (default 2s)
}

type imapClient struct {
	conn net.Conn
	br   *bufio.Reader
	tagN int
	mu   sync.Mutex
}

func dialIMAP(ctx context.Context, addr string, useTLS bool, tlsCfg *tls.Config) (*imapClient, error) {
	var c net.Conn
	var err error
	if useTLS {
		cfg := tlsCfg
		if cfg == nil {
			sni, _, _ := net.SplitHostPort(addr)
			cfg = &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12}
		}
		d := &tls.Dialer{Config: cfg}
		c, err = d.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	ic := &imapClient{conn: c, br: bufio.NewReaderSize(c, 64*1024)}
	// Read server greeting (* OK ...)
	line, err := ic.br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "* OK") {
		_ = c.Close()
		return nil, fmt.Errorf("imap bad greeting: %q (%v)", line, err)
	}
	return ic, nil
}

func (ic *imapClient) cmd(format string, args ...any) ([]string, error) {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	ic.tagN++
	tag := fmt.Sprintf("A%04d", ic.tagN)
	line := fmt.Sprintf("%s "+format+"\r\n", append([]any{tag}, args...)...)
	if _, err := io.WriteString(ic.conn, line); err != nil {
		return nil, err
	}
	var untagged []string
	for {
		resp, err := ic.br.ReadString('\n')
		if err != nil {
			return untagged, err
		}
		resp = strings.TrimRight(resp, "\r\n")
		if strings.HasPrefix(resp, tag+" ") {
			if strings.HasPrefix(resp, tag+" OK") {
				return untagged, nil
			}
			return untagged, fmt.Errorf("imap cmd failed: %s", resp)
		}
		untagged = append(untagged, resp)
	}
}

func (ic *imapClient) appendMsg(mailbox string, body []byte) error {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	ic.tagN++
	tag := fmt.Sprintf("A%04d", ic.tagN)
	if _, err := fmt.Fprintf(ic.conn, "%s APPEND %q (\\Draft) {%d}\r\n", tag, mailbox, len(body)); err != nil {
		return err
	}
	cont, err := ic.br.ReadString('\n')
	if err != nil || !strings.HasPrefix(cont, "+") {
		return fmt.Errorf("imap append continuation failed: %q (%v)", cont, err)
	}
	if _, err := ic.conn.Write(body); err != nil {
		return err
	}
	if _, err := io.WriteString(ic.conn, "\r\n"); err != nil {
		return err
	}
	for {
		resp, err := ic.br.ReadString('\n')
		if err != nil {
			return err
		}
		resp = strings.TrimRight(resp, "\r\n")
		if strings.HasPrefix(resp, tag+" ") {
			if strings.HasPrefix(resp, tag+" OK") {
				return nil
			}
			return fmt.Errorf("imap append rejected: %s", resp)
		}
	}
}

// idleOnce enters RFC 2177 IDLE and returns as soon as `* N EXISTS` arrives or timeout fires.
func (ic *imapClient) idleOnce(timeout time.Duration) error {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	ic.tagN++
	tag := fmt.Sprintf("A%04d", ic.tagN)
	if _, err := fmt.Fprintf(ic.conn, "%s IDLE\r\n", tag); err != nil {
		return err
	}
	cont, err := ic.br.ReadString('\n')
	if err != nil || !strings.HasPrefix(cont, "+") {
		return fmt.Errorf("imap IDLE unsupported: %q (%v)", cont, err)
	}
	_ = ic.conn.SetReadDeadline(time.Now().Add(timeout))
	_, rerr := ic.br.ReadString('\n')
	_ = ic.conn.SetReadDeadline(time.Time{})
	if rerr != nil {
		if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
			return rerr
		}
	}
	if _, err := io.WriteString(ic.conn, "DONE\r\n"); err != nil {
		return err
	}
	for {
		resp, err := ic.br.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(resp, tag+" ") {
			return nil
		}
	}
}

func (ic *imapClient) fetchBodyByUID(uid string) ([]byte, error) {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	ic.tagN++
	tag := fmt.Sprintf("A%04d", ic.tagN)
	if _, err := fmt.Fprintf(ic.conn, "%s UID FETCH %s (BODY[])\r\n", tag, uid); err != nil {
		return nil, err
	}
	var body []byte
	for {
		line, err := ic.br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, tag+" ") {
			if strings.HasPrefix(trimmed, tag+" OK") {
				return body, nil
			}
			return nil, fmt.Errorf("imap fetch failed: %s", trimmed)
		}
		// Parse literal size `{N}`
		if lb := strings.LastIndexByte(trimmed, '{'); lb >= 0 && strings.HasSuffix(trimmed, "}") {
			n, perr := strconv.Atoi(trimmed[lb+1 : len(trimmed)-1])
			if perr == nil && n > 0 && n <= 4*1024*1024 {
				body = make([]byte, n)
				if _, err := io.ReadFull(ic.br, body); err != nil {
					return nil, err
				}
			}
		}
	}
}

func (ic *imapClient) Close() error { return ic.conn.Close() }

// IMAPDeadDropConn exposes a full-duplex net.Conn over IMAP Drafts + RFC 2177 IDLE.
type IMAPDeadDropConn struct {
	cfg      IMAPDeadDropConfig
	txCli    *imapClient
	rxCli    *imapClient
	txPrefix string
	rxPrefix string

	txMu      sync.Mutex
	txSeq     uint64
	rxMu      sync.Mutex
	rxNextSeq uint64
	rxReorder map[uint64][]byte
	rxQueue   *byteQueue

	closed    atomic.Bool
	stopCh    chan struct{}
	closeOnce sync.Once

	AppendsSent atomic.Int64
	IdleWakeups atomic.Int64
}

func computeIMAPTagPrefix(psk, sessionTag, dir string) string {
	mac := hmac.New(sha256.New, []byte("helix-imap-v1:"+psk))
	mac.Write([]byte(sessionTag + ":" + dir))
	return "HX-" + hex.EncodeToString(mac.Sum(nil)[:8])
}

func DialIMAPDeadDrop(ctx context.Context, cfg IMAPDeadDropConfig) (*IMAPDeadDropConn, error) {
	if cfg.ServerAddr == "" {
		return nil, errors.New("imap: ServerAddr required")
	}
	if cfg.Mailbox == "" {
		cfg.Mailbox = "Drafts"
	}
	if cfg.SessionTag == "" {
		cfg.SessionTag = "default"
	}
	if cfg.MaxChunk <= 0 {
		cfg.MaxChunk = 48 * 1024
	}
	if cfg.PollBackup <= 0 {
		cfg.PollBackup = 2 * time.Second
	}

	txCli, err := dialIMAP(ctx, cfg.ServerAddr, cfg.UseTLS, cfg.TLSConfig)
	if err != nil {
		return nil, fmt.Errorf("imap tx dial: %w", err)
	}
	if _, err := txCli.cmd("LOGIN %q %q", cfg.Username, cfg.Password); err != nil {
		_ = txCli.Close()
		return nil, fmt.Errorf("imap tx login: %w", err)
	}

	rxCli, err := dialIMAP(ctx, cfg.ServerAddr, cfg.UseTLS, cfg.TLSConfig)
	if err != nil {
		_ = txCli.Close()
		return nil, fmt.Errorf("imap rx dial: %w", err)
	}
	if _, err := rxCli.cmd("LOGIN %q %q", cfg.Username, cfg.Password); err != nil {
		_ = txCli.Close()
		_ = rxCli.Close()
		return nil, fmt.Errorf("imap rx login: %w", err)
	}
	if _, err := rxCli.cmd("SELECT %q", cfg.Mailbox); err != nil {
		_ = txCli.Close()
		_ = rxCli.Close()
		return nil, fmt.Errorf("imap select %s: %w", cfg.Mailbox, err)
	}

	txDir, rxDir := "C2S", "S2C"
	if cfg.IsServer {
		txDir, rxDir = "S2C", "C2S"
	}
	c := &IMAPDeadDropConn{
		cfg:       cfg,
		txCli:     txCli,
		rxCli:     rxCli,
		txPrefix:  computeIMAPTagPrefix(cfg.PSK, cfg.SessionTag, txDir),
		rxPrefix:  computeIMAPTagPrefix(cfg.PSK, cfg.SessionTag, rxDir),
		rxNextSeq: 1,
		rxReorder: make(map[uint64][]byte),
		rxQueue:   newByteQueue(),
		stopCh:    make(chan struct{}),
	}
	go c.rxIdleLoop()
	return c, nil
}

func (c *IMAPDeadDropConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, ErrTransportClosed
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > c.cfg.MaxChunk {
			n = c.cfg.MaxChunk
		}
		c.txMu.Lock()
		c.txSeq++
		seq := c.txSeq
		var hdr [8]byte
		binary.BigEndian.PutUint64(hdr[:], seq)
		blob := append(hdr[:], p[:n]...)
		b64 := base64.StdEncoding.EncodeToString(blob)
		mimeMsg := fmt.Sprintf("From: notes@local\r\nSubject: %s-%012d\r\nContent-Type: text/plain\r\n\r\n%s",
			c.txPrefix, seq, b64)
		err := c.txCli.appendMsg(c.cfg.Mailbox, []byte(mimeMsg))
		c.txMu.Unlock()
		if err != nil {
			return written, err
		}
		c.AppendsSent.Add(1)
		p = p[n:]
		written += n
	}
	return written, nil
}

func (c *IMAPDeadDropConn) rxIdleLoop() {
	for !c.closed.Load() {
		found, err := c.drainMailbox()
		if err != nil {
			if !c.closed.Load() {
				_ = c.Close()
			}
			return
		}
		if found > 0 {
			continue
		}
		if err := c.rxCli.idleOnce(c.cfg.PollBackup); err != nil {
			if !c.closed.Load() {
				_ = c.Close()
			}
			return
		}
		c.IdleWakeups.Add(1)
	}
}

func (c *IMAPDeadDropConn) drainMailbox() (int, error) {
	lines, err := c.rxCli.cmd("UID SEARCH SUBJECT %q", c.rxPrefix)
	if err != nil {
		return 0, err
	}
	var uids []string
	for _, ln := range lines {
		if strings.HasPrefix(ln, "* SEARCH") {
			fields := strings.Fields(strings.TrimPrefix(ln, "* SEARCH"))
			uids = append(uids, fields...)
		}
	}
	if len(uids) == 0 {
		return 0, nil
	}
	for _, uid := range uids {
		raw, ferr := c.rxCli.fetchBodyByUID(uid)
		if ferr != nil {
			return len(uids), ferr
		}
		idx := bytes.Index(raw, []byte("\r\n\r\n"))
		if idx < 0 {
			continue
		}
		b64 := strings.TrimSpace(string(raw[idx+4:]))
		blob, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(blob) < 8 {
			continue
		}
		seq := binary.BigEndian.Uint64(blob[0:8])
		pay := blob[8:]
		c.rxMu.Lock()
		if seq >= c.rxNextSeq && seq-c.rxNextSeq < 512 { // S1 DoS cap
			if _, dup := c.rxReorder[seq]; !dup && len(c.rxReorder) < 512 {
				c.rxReorder[seq] = pay
			}
			for {
				np, ok := c.rxReorder[c.rxNextSeq]
				if !ok {
					break
				}
				delete(c.rxReorder, c.rxNextSeq)
				c.rxNextSeq++
				c.rxQueue.Push(np)
			}
		}
		c.rxMu.Unlock()
		_, _ = c.rxCli.cmd("UID STORE %s +FLAGS (\\Deleted)", uid)
	}
	_, _ = c.rxCli.cmd("EXPUNGE")
	return len(uids), nil
}

func (c *IMAPDeadDropConn) Read(p []byte) (int, error)         { return c.rxQueue.Read(p) }
func (c *IMAPDeadDropConn) LocalAddr() net.Addr                { return wlAddr{"imap-idle", c.cfg.Username} }
func (c *IMAPDeadDropConn) RemoteAddr() net.Addr               { return wlAddr{"imap-idle", c.cfg.ServerAddr} }
func (c *IMAPDeadDropConn) SetReadDeadline(t time.Time) error  { c.rxQueue.SetReadDeadline(t); return nil }
func (c *IMAPDeadDropConn) SetWriteDeadline(time.Time) error   { return nil }
func (c *IMAPDeadDropConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }

func (c *IMAPDeadDropConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopCh)
		c.rxQueue.Close(io.EOF)
		_ = c.rxCli.Close()
		_ = c.txCli.Close()
	})
	return nil
}

// =============================================================================
// EMBEDDED RFC 3501 / RFC 2177 IMAP4rev1 IN-MEMORY SERVER (FOR E2E BENCHMARKS)
// =============================================================================

type imapMsg struct {
	uid     uint64
	subject string
	body    []byte
	deleted bool
}

type EmbeddedIMAPServer struct {
	ln       net.Listener
	mu       sync.Mutex
	nextUID  uint64
	msgs     []*imapMsg
	waiters  map[chan struct{}]struct{}
	closed   atomic.Bool
}

func StartEmbeddedIMAPServer(listenAddr string) (*EmbeddedIMAPServer, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	s := &EmbeddedIMAPServer{
		ln:      ln,
		nextUID: 1,
		waiters: make(map[chan struct{}]struct{}),
	}
	go s.acceptLoop()
	return s, nil
}

func (s *EmbeddedIMAPServer) Addr() string { return s.ln.Addr().String() }
func (s *EmbeddedIMAPServer) Close() error {
	s.closed.Store(true)
	return s.ln.Close()
}

func (s *EmbeddedIMAPServer) notifyIdleLocked() {
	for ch := range s.waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *EmbeddedIMAPServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *EmbeddedIMAPServer) handleConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 64*1024)
	_, _ = io.WriteString(c, "* OK Helix-IMAP4rev1 READY\r\n")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 {
			continue
		}
		tag := parts[0]
		cmd := strings.ToUpper(parts[1])
		arg := ""
		if len(parts) == 3 {
			arg = parts[2]
		}
		switch cmd {
		case "LOGIN", "SELECT":
			_, _ = fmt.Fprintf(c, "%s OK %s completed\r\n", tag, cmd)
		case "APPEND":
			lb := strings.LastIndexByte(arg, '{')
			rb := strings.LastIndexByte(arg, '}')
			if lb < 0 || rb <= lb {
				_, _ = fmt.Fprintf(c, "%s BAD missing literal\r\n", tag)
				continue
			}
			sz, _ := strconv.Atoi(arg[lb+1 : rb])
			_, _ = io.WriteString(c, "+ Ready for literal data\r\n")
			body := make([]byte, sz)
			if _, err := io.ReadFull(br, body); err != nil {
				return
			}
			_, _ = br.ReadString('\n') // consume trailing CRLF
			subj := ""
			for _, hl := range strings.Split(string(body), "\r\n") {
				if strings.HasPrefix(hl, "Subject: ") {
					subj = strings.TrimPrefix(hl, "Subject: ")
					break
				}
				if hl == "" {
					break
				}
			}
			s.mu.Lock()
			uid := s.nextUID
			s.nextUID++
			s.msgs = append(s.msgs, &imapMsg{uid: uid, subject: subj, body: body})
			s.notifyIdleLocked()
			s.mu.Unlock()
			_, _ = fmt.Fprintf(c, "%s OK APPEND completed\r\n", tag)

		case "IDLE":
			ch := make(chan struct{}, 1)
			s.mu.Lock()
			s.waiters[ch] = struct{}{}
			s.mu.Unlock()
			_, _ = io.WriteString(c, "+ idling\r\n")
			doneCh := make(chan struct{})
			go func() {
				for {
					ln, rerr := br.ReadString('\n')
					if rerr != nil || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(ln)), "DONE") {
						close(doneCh)
						return
					}
				}
			}()
		idleWait:
			for {
				select {
				case <-ch:
					s.mu.Lock()
					cnt := len(s.msgs)
					s.mu.Unlock()
					_, _ = fmt.Fprintf(c, "* %d EXISTS\r\n", cnt)
				case <-doneCh:
					break idleWait
				}
			}
			s.mu.Lock()
			delete(s.waiters, ch)
			s.mu.Unlock()
			_, _ = fmt.Fprintf(c, "%s OK IDLE terminated\r\n", tag)

		case "UID":
			sub := strings.SplitN(arg, " ", 2)
			if len(sub) < 2 {
				_, _ = fmt.Fprintf(c, "%s BAD\r\n", tag)
				continue
			}
			switch strings.ToUpper(sub[0]) {
			case "SEARCH":
				needle := strings.Trim(strings.TrimPrefix(sub[1], "SUBJECT "), "\"")
				s.mu.Lock()
				var found []string
				for _, m := range s.msgs {
					if !m.deleted && strings.Contains(m.subject, needle) {
						found = append(found, strconv.FormatUint(m.uid, 10))
					}
				}
				s.mu.Unlock()
				if len(found) > 0 {
					_, _ = fmt.Fprintf(c, "* SEARCH %s\r\n", strings.Join(found, " "))
				} else {
					_, _ = io.WriteString(c, "* SEARCH\r\n")
				}
				_, _ = fmt.Fprintf(c, "%s OK SEARCH completed\r\n", tag)
			case "FETCH":
				fparts := strings.Fields(sub[1])
				uid, _ := strconv.ParseUint(fparts[0], 10, 64)
				s.mu.Lock()
				var body []byte
				for _, m := range s.msgs {
					if m.uid == uid {
						body = m.body
						break
					}
				}
				s.mu.Unlock()
				if body != nil {
					_, _ = fmt.Fprintf(c, "* 1 FETCH (UID %d BODY[] {%d}\r\n", uid, len(body))
					_, _ = c.Write(body)
					_, _ = io.WriteString(c, ")\r\n")
				}
				_, _ = fmt.Fprintf(c, "%s OK FETCH completed\r\n", tag)
			case "STORE":
				fparts := strings.Fields(sub[1])
				uid, _ := strconv.ParseUint(fparts[0], 10, 64)
				s.mu.Lock()
				for _, m := range s.msgs {
					if m.uid == uid {
						m.deleted = true
					}
				}
				s.mu.Unlock()
				_, _ = fmt.Fprintf(c, "%s OK STORE completed\r\n", tag)
			}
		case "EXPUNGE":
			s.mu.Lock()
			kept := s.msgs[:0]
			for _, m := range s.msgs {
				if !m.deleted {
					kept = append(kept, m)
				}
			}
			s.msgs = kept
			s.mu.Unlock()
			_, _ = fmt.Fprintf(c, "%s OK EXPUNGE completed\r\n", tag)
		default:
			_, _ = fmt.Fprintf(c, "%s OK\r\n", tag)
		}
	}
}
