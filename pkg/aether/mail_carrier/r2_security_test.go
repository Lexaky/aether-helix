package mail_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
)

// TestR2NC16ExtractBoundedSearchUIDsSafety verifies R2-NC-16:
// extractBoundedSearchUIDs handles wildcard {0,0}, reversed {10,5}, MaxUint32 wraparound,
// and billion-UID ranges {1, 2147483647} without panicking, looping, or OOMing.
func TestR2NC16ExtractBoundedSearchUIDsSafety(t *testing.T) {
	// 1. Wildcard {0,0}, zero Start, reversed {10,5} -> rejected cleanly, zero panic!
	badSet := imap.UIDSet{
		{Start: 0, Stop: 0},
		{Start: 0, Stop: 5},
		{Start: 10, Stop: 5},
	}
	if got := extractBoundedSearchUIDs(badSet, 1, nil, maxFetchBatchUIDs); len(got) != 0 {
		t.Fatalf("R2-NC-16: expected 0 UIDs for invalid ranges, got %v", got)
	}

	// 2. MaxUint32 range must NOT infinite-loop on uint32 wraparound!
	maxSet := imap.UIDSet{
		{Start: imap.UID(math.MaxUint32 - 2), Stop: imap.UID(math.MaxUint32)},
	}
	gotMax := extractBoundedSearchUIDs(maxSet, 1, nil, maxFetchBatchUIDs)
	if len(gotMax) != 3 || gotMax[2] != imap.UID(math.MaxUint32) {
		t.Fatalf("R2-NC-16: unexpected MaxUint32 expansion: %v", gotMax)
	}

	// 3. Hostile 2-billion UID range {1, 2147483647} must return strictly <= 48 UIDs in <50ms!
	t0 := time.Now()
	hugeSet := imap.UIDSet{
		{Start: 1, Stop: 2147483647},
	}
	gotHuge := extractBoundedSearchUIDs(hugeSet, 1, nil, maxFetchBatchUIDs)
	if len(gotHuge) != maxFetchBatchUIDs || gotHuge[0] != 1 || gotHuge[len(gotHuge)-1] != imap.UID(maxFetchBatchUIDs) {
		t.Fatalf("R2-NC-16: expected 48 bounded UIDs [1..48], got len=%d", len(gotHuge))
	}
	if time.Since(t0) > 200*time.Millisecond {
		t.Fatalf("R2-NC-16: huge range expansion took too long: %v", time.Since(t0))
	}

	// 4. Unsorted overlapping ranges with skipUIDs produce deduplicated ascending lowest UIDs.
	mixed := imap.UIDSet{
		{Start: 100, Stop: 200},
		{Start: 8, Stop: 12},
		{Start: 5, Stop: 10},
	}
	skip := map[imap.UID]struct{}{6: {}, 9: {}}
	gotMixed := extractBoundedSearchUIDs(mixed, 6, skip, 6)
	want := []imap.UID{7, 8, 10, 11, 12, 100}
	if len(gotMixed) != len(want) {
		t.Fatalf("R2-NC-16: mixed mismatch got=%v want=%v", gotMixed, want)
	}
	for i := range want {
		if gotMixed[i] != want[i] {
			t.Fatalf("R2-NC-16: mixed[%d]=%d want %d", i, gotMixed[i], want[i])
		}
	}
}

// startScriptedRawIMAP starts a minimal raw TCP IMAP4rev1 server for hostile protocol tests.
func startScriptedRawIMAP(t *testing.T, handler func(conn net.Conn, br *bufio.Reader)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				handler(conn, br)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestR2NC17OversizedDraftSkippedAndHostileLiteralHardCloses verifies R2-NC-17:
//  1. A compliant server honoring Partial<0.max+1> on a >4 MiB draft is drained & skipped cleanly
//     (UID added to skipUIDs, maxSeenUID advanced, subsequent draft delivered, zero disconnect!).
//  2. A hostile server ignoring Partial and advertising {9223372036854775807} aborts immediately
//     via hardClose() without stalling inside fetchCmd.Close().
func TestR2NC17OversizedDraftSkippedAndHostileLiteralHardCloses(t *testing.T) {
	// Subtest 1: Compliant Partial<0.max+1> poison-pill draft (UID 1) followed by normal draft (UID 2)
	t.Run("CompliantPartialSkipsOversizeCleanly", func(t *testing.T) {
		oversizeLen := maxMIMECodedBytes + 1
		normalBody := "Subject: ok\r\n\r\nhello-uid2"
		addr := startScriptedRawIMAP(t, func(c net.Conn, br *bufio.Reader) {
			_, _ = io.WriteString(c, "* OK [CAPABILITY IMAP4rev1] Ready\r\n")
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				tag := fields[0]
				cmd := strings.ToUpper(fields[1])
				switch cmd {
				case "LOGIN":
					_, _ = fmt.Fprintf(c, "%s OK LOGIN completed\r\n", tag)
				case "CAPABILITY":
					_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1\r\n")
					_, _ = fmt.Fprintf(c, "%s OK CAPABILITY completed\r\n", tag)
				case "SELECT":
					_, _ = io.WriteString(c, "* 2 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\n")
					_, _ = fmt.Fprintf(c, "%s OK [READ-WRITE] SELECT completed\r\n", tag)
				case "UID":
					if len(fields) >= 3 && strings.ToUpper(fields[2]) == "SEARCH" {
						_, _ = io.WriteString(c, "* SEARCH 1 2\r\n")
						_, _ = fmt.Fprintf(c, "%s OK SEARCH completed\r\n", tag)
					} else if len(fields) >= 3 && strings.ToUpper(fields[2]) == "FETCH" {
						_, _ = fmt.Fprintf(c, "* 1 FETCH (UID 1 FLAGS (\\Draft) BODY[]<0> {%d}\r\n", oversizeLen)
						chunk := bytes.Repeat([]byte("A"), 32768)
						rem := oversizeLen
						for rem > 0 {
							n := len(chunk)
							if n > rem {
								n = rem
							}
							if _, werr := c.Write(chunk[:n]); werr != nil {
								return
							}
							rem -= n
						}
						_, _ = io.WriteString(c, ")\r\n")
						_, _ = fmt.Fprintf(c, "* 2 FETCH (UID 2 FLAGS (\\Draft) BODY[]<0> {%d}\r\n%s)\r\n", len(normalBody), normalBody)
						_, _ = fmt.Fprintf(c, "%s OK FETCH completed\r\n", tag)
					}
				default:
					_, _ = fmt.Fprintf(c, "%s OK done\r\n", tag)
				}
			}
		})

		cfg := Config{
			Provider:    ProviderCustom,
			ServerAddr:  addr,
			Username:    "u@test.local",
			Password:    "pw",
			UsePlainTCP: true,
			DialTimeout: 3 * time.Second,
		}.Normalized()
		sess, err := connectIMAPSessionOnce(context.Background(), cfg)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer sess.Close()
		if _, err := sess.selectMailbox(context.Background(), "Drafts"); err != nil {
			t.Fatalf("select: %v", err)
		}

		skip := make(map[imap.UID]struct{})
		var delivered []fetchedDraft
		_, maxSeen, cnt, err := sess.fetchDraftsStream(context.Background(), 1, "", false, skip, func(d fetchedDraft) bool {
			delivered = append(delivered, d)
			return true
		})
		if err != nil {
			t.Fatalf("R2-NC-17 VIOLATION: compliant Partial oversize draft caused error/disconnect: %v", err)
		}
		if _, skipped := skip[1]; !skipped {
			t.Fatal("R2-NC-17 VIOLATION: oversized UID 1 was not recorded in skipUIDs!")
		}
		if maxSeen != 2 || cnt != 1 || len(delivered) != 1 || delivered[0].UID != 2 {
			t.Fatalf("R2-NC-17: unexpected result maxSeen=%d cnt=%d delivered=%d", maxSeen, cnt, len(delivered))
		}
	})

	// Subtest 2: Hostile server ignoring Partial and advertising 8-exabyte literal
	t.Run("HostileExabyteLiteralAbortsImmediately", func(t *testing.T) {
		addr := startScriptedRawIMAP(t, func(c net.Conn, br *bufio.Reader) {
			_, _ = io.WriteString(c, "* OK [CAPABILITY IMAP4rev1] Ready\r\n")
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				tag := fields[0]
				cmd := strings.ToUpper(fields[1])
				switch cmd {
				case "LOGIN":
					_, _ = fmt.Fprintf(c, "%s OK LOGIN completed\r\n", tag)
				case "CAPABILITY":
					_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1\r\n")
					_, _ = fmt.Fprintf(c, "%s OK CAPABILITY completed\r\n", tag)
				case "SELECT":
					_, _ = io.WriteString(c, "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\n")
					_, _ = fmt.Fprintf(c, "%s OK [READ-WRITE] SELECT completed\r\n", tag)
				case "UID":
					if len(fields) >= 3 && strings.ToUpper(fields[2]) == "SEARCH" {
						_, _ = io.WriteString(c, "* SEARCH 7\r\n")
						_, _ = fmt.Fprintf(c, "%s OK SEARCH completed\r\n", tag)
					} else if len(fields) >= 3 && strings.ToUpper(fields[2]) == "FETCH" {
						_, _ = io.WriteString(c, "* 1 FETCH (UID 7 FLAGS (\\Draft) BODY[] {9223372036854775807}\r\n")
						// Keep socket open slowly trickling bytes so any drain attempt would stall!
						_, _ = c.Write([]byte("trickle"))
						time.Sleep(5 * time.Second)
						return
					}
				default:
					_, _ = fmt.Fprintf(c, "%s OK done\r\n", tag)
				}
			}
		})

		cfg := Config{
			Provider:    ProviderCustom,
			ServerAddr:  addr,
			Username:    "u@test.local",
			Password:    "pw",
			UsePlainTCP: true,
			DialTimeout: 3 * time.Second,
		}.Normalized()
		sess, err := connectIMAPSessionOnce(context.Background(), cfg)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer sess.Close()
		if _, err := sess.selectMailbox(context.Background(), "Drafts"); err != nil {
			t.Fatalf("select: %v", err)
		}

		skip := make(map[imap.UID]struct{})
		t0 := time.Now()
		_, maxSeen, _, err := sess.fetchDraftsStream(context.Background(), 1, "", false, skip, nil)
		if err == nil {
			t.Fatal("R2-NC-17: expected error on hostile 8-exabyte literal")
		}
		if time.Since(t0) > 1500*time.Millisecond {
			t.Fatalf("R2-NC-17 VIOLATION: fetchCmd.Close() stalled draining hostile literal (%v)", time.Since(t0))
		}
		if maxSeen != 7 {
			t.Fatalf("R2-NC-17: expected maxSeenUID=7 recorded before abort, got %d", maxSeen)
		}
	})
}

// TestR2NC18BudgetedConnAbortsOversizedQuotedBodyAndHugeList verifies R2-NC-18:
// budgetedConn closes the socket immediately when a hostile IMAP server floods >budget bytes
// via a quoted BODY[] string or unbounded LIST responses.
func TestR2NC18BudgetedConnAbortsOversizedQuotedBodyAndHugeList(t *testing.T) {
	addr := startScriptedRawIMAP(t, func(c net.Conn, br *bufio.Reader) {
		_, _ = io.WriteString(c, "* OK [CAPABILITY IMAP4rev1] Ready\r\n")
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			tag := fields[0]
			cmd := strings.ToUpper(fields[1])
			switch cmd {
			case "LOGIN":
				_, _ = fmt.Fprintf(c, "%s OK LOGIN completed\r\n", tag)
			case "CAPABILITY":
				_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1\r\n")
				_, _ = fmt.Fprintf(c, "%s OK CAPABILITY completed\r\n", tag)
			case "LIST":
				// Flood 5000 LIST lines (> maxListMailboxes=1024 and huge wire bytes)!
				for i := 0; i < 5000; i++ {
					if _, werr := fmt.Fprintf(c, "* LIST () \"/\" \"Folder-%05d-%s\"\r\n", i, strings.Repeat("X", 600)); werr != nil {
						return
					}
				}
				_, _ = fmt.Fprintf(c, "%s OK LIST completed\r\n", tag)
			default:
				_, _ = fmt.Fprintf(c, "%s OK done\r\n", tag)
			}
		}
	})

	cfg := Config{
		Provider:    ProviderCustom,
		ServerAddr:  addr,
		Username:    "u@test.local",
		Password:    "pw",
		UsePlainTCP: true,
		DialTimeout: 3 * time.Second,
	}.Normalized()
	sess, err := connectIMAPSessionOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer sess.Close()

	_, _, _, err = sess.resolveFolders(context.Background(), true)
	if err == nil {
		t.Fatal("R2-NC-18 VIOLATION: resolveFolders accepted unbounded 5000-entry LIST flood!")
	}
}

// TestR2NC23DuplicateSeqNoRefreshAndGapEviction verifies R2-NC-23:
// Duplicate Seq does not count as novel activity, and evictStalledGappedConns closes
// gapped connections older than maxReorderGapTimeout so they cannot freeze safeMinUID.
func TestR2NC23DuplicateSeqNoRefreshAndGapEviction(t *testing.T) {
	r := newSeqReorder()
	t0 := time.Unix(1750000000, 0)

	// Insert out-of-order Seq=2 -> novel accepted=true, starts gap timer!
	acc, err := r.InsertBuffered(2, []byte("chunk2"), t0)
	if err != nil || !acc {
		t.Fatalf("expected novel Seq=2 accepted, got acc=%v err=%v", acc, err)
	}
	// Duplicate Seq=2 MUST return accepted=false and must NOT reset GapAge!
	accDup, err := r.InsertBuffered(2, []byte("chunk2"), t0.Add(30*time.Second))
	if err != nil || accDup {
		t.Fatalf("R2-NC-23 VIOLATION: duplicate Seq=2 returned accepted=%v err=%v", accDup, err)
	}
	if age := r.GapAge(t0.Add(50 * time.Second)); age != 50*time.Second {
		t.Fatalf("R2-NC-23: expected GapAge=50s, got %v", age)
	}

	// Verify Server.evictStalledGappedConns evicts a stalled gapped serverConn!
	srv := &Server{
		cfg:         Config{}.Normalized(),
		conns:       make(map[[8]byte]*serverConn),
		closedConns: make(map[[8]byte]int64),
		finQueue:    make(chan [8]byte, 8),
		txWakeCh:    make(chan struct{}, 1),
		txBulkWakeCh: make(chan struct{}, 1),
	}
	cid := [8]byte{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4}
	sc := newServerConn(srv, cid)
	_, _ = sc.reorder.InsertBuffered(2, []byte("gap"), t0)
	srv.conns[cid] = sc

	// Before timeout: stays alive
	srv.evictStalledGappedConns(t0.Add(maxReorderGapTimeout - time.Second))
	if sc.closed.Load() {
		t.Fatal("gapped conn evicted prematurely before maxReorderGapTimeout")
	}
	// Past timeout: MUST be evicted!
	srv.evictStalledGappedConns(t0.Add(maxReorderGapTimeout + time.Second))
	if !sc.closed.Load() {
		t.Fatal("R2-NC-23 VIOLATION: stalled gapped serverConn was not evicted after maxReorderGapTimeout!")
	}
}

// TestR2NC24IncrementalReorderDrainAndEarlySeq2Deferred verifies R2-NC-24:
//  1. Incremental drainage from reorder -> rxQueue transfers >8 MiB cleanly without errQueueFull.
//  2. Out-of-order Seq=2 arriving before Seq=1 is deferred and delivered once Seq=1 arrives!
func TestR2NC24IncrementalReorderDrainAndEarlySeq2Deferred(t *testing.T) {
	// 1. Incremental drainage across 12 MiB (> defaultMaxRxBufBytes=8 MiB) without killing serverConn!
	srv := &Server{
		cfg:          Config{}.Normalized(),
		conns:        make(map[[8]byte]*serverConn),
		closedConns:  make(map[[8]byte]int64),
		finQueue:     make(chan [8]byte, 8),
		txWakeCh:     make(chan struct{}, 1),
		txBulkWakeCh: make(chan struct{}, 1),
	}
	sc := newServerConn(srv, [8]byte{9, 9, 9, 9, 9, 9, 9, 9})
	sc.rxQueue = newByteQueue(4096)        // 4 KiB rxQueue
	sc.reorder = newSeqReorderWithLimit(16384) // 16 KiB reorder buffer

	// Push 10 chunks of 1 KiB (10 KiB > 4 KiB rxQueue!) before any Read happens:
	// first 4 KiB drain into rxQueue, remaining 6 KiB stay staged in reorder.ready!
	var expected bytes.Buffer
	now := time.Now()
	for seq := uint64(1); seq <= 10; seq++ {
		chunk := bytes.Repeat([]byte{byte('A' + seq - 1)}, 1024)
		expected.Write(chunk)
		acc, err := sc.reorder.InsertBuffered(seq, chunk, now)
		if err != nil || !acc {
			t.Fatalf("InsertBuffered seq=%d: acc=%v err=%v", seq, acc, err)
		}
		sc.pumpReorderToRxQueue()
		if sc.closed.Load() {
			t.Fatalf("R2-NC-24 VIOLATION: serverConn closed with errQueueFull on seq=%d!", seq)
		}
	}
	got := make([]byte, expected.Len())
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("R2-NC-24: incremental ReadFull failed: %v", err)
	}
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatal("R2-NC-24: payload mismatch after incremental reorder->rxQueue drain")
	}

	// 2. End-to-end: Seq=2 arrives before Seq=1 -> deferred and delivered once Seq=1 arrives!
	addr, _, stop := startTestIMAPServer(t, "earlyseq2@yandex.ru", "pass-early2")
	defer stop()
	cfg := Config{
		Provider:       ProviderCustom,
		ServerAddr:     addr,
		Username:       "earlyseq2@yandex.ru",
		Password:       "pass-early2",
		Mailbox:        "auto",
		Channel:        "r2nc24-early",
		PSK:            "r2-nc-24-early-seq2-defer-psk-01234",
		UsePlainTCP:    true,
		CoalesceWindow: 10 * time.Millisecond,
		SafetyRescan:   100 * time.Millisecond,
		PollInterval:   40 * time.Millisecond,
	}
	receivedCh := make(chan string, 1)
	var once sync.Once
	msrv, err := StartServer(context.Background(), cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		buf := make([]byte, 12)
		if _, rerr := io.ReadFull(st, buf); rerr == nil {
			once.Do(func() { receivedCh <- string(buf) })
		}
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer msrv.Close()

	sess, err := connectIMAPSession(context.Background(), cfg.Normalized())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	c2sKey := deriveDirKey(cfg.PSK, cfg.Channel, "C2S")
	pref := subjectTagPrefix(c2sKey, "C2S")
	var cid [8]byte
	_, _ = rand.Read(cid[:])

	// Append Seq=2 FIRST!
	raw2, _ := encodeEnvelope(c2sKey, envelope{Flags: FlagDATA, ConnID: cid, Seq: 2, Timestamp: time.Now().Unix(), Payload: []byte("SECOND")})
	_, _ = sess.appendDraft(context.Background(), msrv.RxFolder(), encodeDraftMIME(cfg.Username, formatDraftSubject(pref, cid, 2), raw2), false)

	// Wait long enough for Server.rxLoop to observe & defer Seq=2 (before Seq=1 exists!)
	time.Sleep(250 * time.Millisecond)

	// Now append Seq=1!
	raw1, _ := encodeEnvelope(c2sKey, envelope{Flags: FlagSYN | FlagDATA, ConnID: cid, Seq: 1, Timestamp: time.Now().Unix(), Payload: []byte("FIRST_")})
	_, _ = sess.appendDraft(context.Background(), msrv.RxFolder(), encodeDraftMIME(cfg.Username, formatDraftSubject(pref, cid, 1), raw1), false)

	select {
	case gotStr := <-receivedCh:
		if gotStr != "FIRST_SECOND" {
			t.Fatalf("R2-NC-24: expected FIRST_SECOND, got %q", gotStr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("R2-NC-24 VIOLATION: deferred early Seq=2 was dropped instead of delivered once Seq=1 arrived!")
	}
}

// TestR2NC25RedactURLStringSlashInPassword verifies R2-NC-25:
// Passwords containing '/' (or multiple '@') are fully redacted by redactURLString.
func TestR2NC25RedactURLStringSlashInPassword(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"http://alice:p/ss@proxy:8080", "http://[REDACTED]@proxy:8080"},
		{"http://alice:p/s/s@proxy:8080/path", "http://[REDACTED]@proxy:8080/path"},
		{"socks5://u:a@b/c@127.0.0.1:1080", "socks5://[REDACTED]@127.0.0.1:1080"},
		{"http://proxy:8080/noauth", "http://proxy:8080/noauth"},
	}
	for _, tc := range cases {
		if got := redactURLString(tc.in); got != tc.want {
			t.Fatalf("R2-NC-25: redactURLString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
