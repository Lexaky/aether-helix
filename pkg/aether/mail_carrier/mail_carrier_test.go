package mail_carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

func startTestIMAPServer(t *testing.T, user, pass string) (addr string, memUser *imapmemserver.User, stop func()) {
	t.Helper()
	memSrv := imapmemserver.New()
	u := imapmemserver.NewUser(user, pass)
	if err := u.Create("INBOX", nil); err != nil {
		t.Fatalf("create INBOX: %v", err)
	}
	if err := u.Create("Drafts", &imap.CreateOptions{SpecialUse: []imap.MailboxAttr{imap.MailboxAttrDrafts}}); err != nil {
		t.Fatalf("create Drafts: %v", err)
	}
	memSrv.AddUser(u)

	srv := imapserver.New(&imapserver.Options{
		NewSession: func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memSrv.NewSession(), nil, nil
		},
		Caps: imap.CapSet{
			imap.CapIMAP4rev1:   {},
			imap.CapIdle:        {},
			imap.CapLiteralPlus: {},
			imap.CapUIDPlus:     {},
			imap.CapMove:        {},
		},
		InsecureAuth: true,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen imap test: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), u, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func TestEnvelopeAuthAndDoSBounds(t *testing.T) {
	key := deriveDirKey("super-secret-psk-1234567890", "chan1", "C2S")
	wrongKey := deriveDirKey("wrong-secret-psk-1234567890", "chan1", "C2S")
	var cid [8]byte
	_, _ = rand.Read(cid[:])

	payload := []byte("encrypted-helix-frame-payload-0123456789")
	raw, err := encodeEnvelope(key, envelope{
		Flags:     FlagSYN | FlagDATA,
		ConnID:    cid,
		Seq:       7,
		Timestamp: 1734760000,
		Payload:   payload,
	})
	if err != nil {
		t.Fatalf("encodeEnvelope: %v", err)
	}

	// MIME round-trip with 76-char line wrapping
	mime := encodeDraftMIME("box@yandex.ru", formatDraftSubject(subjectTagPrefix(key, "C2S"), cid, 7), raw)
	if !bytes.Contains(mime, []byte("Content-Transfer-Encoding: base64\r\n")) {
		t.Fatalf("missing RFC 2045 base64 header")
	}
	decodedMIME, ok := decodeDraftMIME(mime)
	if !ok {
		t.Fatalf("decodeDraftMIME failed")
	}
	got, err := decodeEnvelope(key, decodedMIME)
	if err != nil {
		t.Fatalf("decodeEnvelope: %v", err)
	}
	if got.ConnID != cid || got.Seq != 7 || got.Flags != (FlagSYN|FlagDATA) || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("envelope mismatch: %+v", got)
	}

	// Wrong key rejected
	if _, err := decodeEnvelope(wrongKey, decodedMIME); err != errEnvelopeAuth {
		t.Fatalf("expected errEnvelopeAuth for wrong key, got %v", err)
	}

	// Single-bit tamper rejected
	tampered := append([]byte(nil), decodedMIME...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := decodeEnvelope(key, tampered); err != errEnvelopeAuth {
		t.Fatalf("expected errEnvelopeAuth for tampered MAC, got %v", err)
	}

	// Oversized length field rejected before allocation
	oversized := make([]byte, envHeaderSize+envMACSize)
	oversized[0], oversized[1], oversized[2], oversized[3] = envMagic0, envMagic1, envMagic2, envVer
	oversized[29], oversized[30], oversized[31], oversized[32] = 0x7F, 0xFF, 0xFF, 0xFF
	if _, err := decodeEnvelope(key, oversized); err != errOversizedEnvelope {
		t.Fatalf("expected errOversizedEnvelope, got %v", err)
	}
}

func TestMailCarrierDualFolderBidirectionalAndReconnect(t *testing.T) {
	addr, _, stop := startTestIMAPServer(t, "alice@yandex.ru", "app-pass-123456")
	defer stop()

	baseCfg := Config{
		Provider:       ProviderCustom,
		ServerAddr:     addr,
		Username:       "alice@yandex.ru",
		Password:       "app-pass-123456",
		Mailbox:        "auto",
		Channel:        "testchan",
		PSK:            "test-psk-0123456789abcdef0123456789abcdef",
		UsePlainTCP:    true,
		MaxChunkBytes:  16 * 1024,
		CoalesceWindow: 10 * time.Millisecond,
		SafetyRescan:   250 * time.Millisecond,
	}

	srv, err := StartServer(context.Background(), baseCfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st) // echo server
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	if srv.TxFolder() != "Aether-testchan-S2C" || srv.RxFolder() != "Aether-testchan-C2S" {
		t.Fatalf("expected dedicated folders, got tx=%q rx=%q", srv.TxFolder(), srv.RxFolder())
	}

	// Probe check
	pr, err := Probe(context.Background(), baseCfg, true)
	if err != nil || !pr.OK || !pr.HasIdle || !pr.HasLiteralP || !pr.HasUIDPlus {
		t.Fatalf("Probe failed: res=%+v err=%v", pr, err)
	}

	// Session 1: 180 KiB multi-chunk echo
	cli1, err := Dial(context.Background(), baseCfg)
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	payload := make([]byte, 180*1024)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		_, werr := cli1.Write(payload)
		errCh <- werr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cli1, got); err != nil {
		t.Fatalf("ReadFull 1: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write 1: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo payload mismatch")
	}
	st := cli1.Stats()
	if st.DraftsSent == 0 || st.DraftsRecv == 0 || st.BytesTx != int64(len(payload)) || st.BytesRx != int64(len(payload)) {
		t.Fatalf("unexpected stats: %+v", st)
	}
	_ = cli1.Close()
	cli1.WaitClosed()

	// Session 2: fresh client restart over the exact same running server!
	cli2, err := Dial(context.Background(), baseCfg)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	msg2 := []byte("second-client-session-after-reconnect")
	if _, err := cli2.Write(msg2); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(cli2, got2); err != nil {
		t.Fatalf("ReadFull 2: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("session 2 mismatch: %q", string(got2))
	}
	_ = cli2.Close()
	cli2.WaitClosed()
}

func TestMailCarrierParallelMultiLaneOrderAndThroughput(t *testing.T) {
	addr, _, stop := startTestIMAPServer(t, "multi@yandex.ru", "pass-multi-123")
	defer stop()

	cfg := Config{
		Provider:           ProviderCustom,
		ServerAddr:         addr,
		Username:           "multi@yandex.ru",
		Password:           "pass-multi-123",
		Mailbox:            "auto",
		Channel:            "lanes",
		PSK:                "parallel-lanes-psk-0123456789abcdef",
		UsePlainTCP:        true,
		TxWorkers:          4,
		MaxChunkBytes:      32 * 1024,
		CoalesceWindow:     5 * time.Millisecond,
		ActivePollInterval: 20 * time.Millisecond,
		SafetyRescan:       250 * time.Millisecond,
	}

	srv, err := StartServer(context.Background(), cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()
	if srv.TxWorkers() != 4 {
		t.Fatalf("expected 4 server TX lanes, got %d", srv.TxWorkers())
	}

	cli, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() {
		_ = cli.Close()
		cli.WaitClosed()
	}()
	if st := cli.Stats(); st.TxWorkers != 4 {
		t.Fatalf("expected 4 client TX lanes, got %d", st.TxWorkers)
	}

	// Stream 1 MiB across 4 parallel TX lanes in both directions and verify exact byte-for-byte ordering!
	payload := make([]byte, 1024*1024)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		for off := 0; off < len(payload); off += 16 * 1024 {
			end := off + 16*1024
			if end > len(payload) {
				end = len(payload)
			}
			if _, werr := cli.Write(payload[off:end]); werr != nil {
				errCh <- werr
				return
			}
		}
		errCh <- nil
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatalf("ReadFull 1MiB: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write 1MiB: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("1 MiB parallel multi-lane payload mismatch!")
	}
}

func TestMailCarrierSingleDraftsPreservesUserDrafts(t *testing.T) {
	addr, memUser, stop := startTestIMAPServer(t, "bob@mail.ru", "pass-xyz")
	defer stop()

	// Plant a real unrelated user draft in "Drafts" BEFORE starting tunnel!
	userDraftRaw := "From: bob@mail.ru\r\nSubject: My personal tax notes\r\n\r\nDo not delete this draft!\r\n"
	_, err := memUser.Append("Drafts", strings.NewReader(userDraftRaw), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft}})
	if err != nil {
		t.Fatalf("plant user draft: %v", err)
	}

	cfg := Config{
		Provider:       ProviderCustom,
		ServerAddr:     addr,
		Username:       "bob@mail.ru",
		Password:       "pass-xyz",
		Mailbox:        "Drafts", // force single Drafts folder mode!
		Channel:        "single",
		PSK:            "single-folder-psk-0123456789abcdef",
		UsePlainTCP:    true,
		CoalesceWindow: 10 * time.Millisecond,
		SafetyRescan:   250 * time.Millisecond,
	}

	srv, err := StartServer(context.Background(), cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	if err != nil {
		t.Fatalf("StartServer single Drafts: %v", err)
	}
	defer srv.Close()

	// Run two concurrent clients simultaneously on the single Drafts folder!
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cli, derr := Dial(context.Background(), cfg)
			if derr != nil {
				t.Errorf("client %d Dial: %v", idx, derr)
				return
			}
			defer func() {
				_ = cli.Close()
				cli.WaitClosed()
			}()
			msg := bytes.Repeat([]byte{byte('A' + idx)}, 24*1024)
			go func() { _, _ = cli.Write(msg) }()
			buf := make([]byte, len(msg))
			if _, rerr := io.ReadFull(cli, buf); rerr != nil {
				t.Errorf("client %d ReadFull: %v", idx, rerr)
				return
			}
			if !bytes.Equal(buf, msg) {
				t.Errorf("client %d payload mismatch", idx)
			}
		}(i)
	}
	wg.Wait()

	// Verify the user's personal draft is 100% untouched!
	checkSess, err := connectIMAPSession(context.Background(), cfg)
	if err != nil {
		t.Fatalf("verify session: %v", err)
	}
	defer checkSess.Close()
	if _, err := checkSess.selectMailbox(context.Background(), "Drafts"); err != nil {
		t.Fatalf("select Drafts: %v", err)
	}
	drafts, err := checkSess.fetchDrafts(context.Background(), 1, "My personal tax notes")
	if err != nil || len(drafts) != 1 || !bytes.Contains(drafts[0].Body, []byte("Do not delete this draft!")) {
		t.Fatalf("personal user draft was modified or deleted! drafts=%d err=%v", len(drafts), err)
	}
}

func TestMailCarrierNoGoroutineLeakOnClose(t *testing.T) {
	addr, _, stop := startTestIMAPServer(t, "leak@yandex.ru", "leak-pass")
	defer stop()

	cfg := Config{
		Provider:       ProviderCustom,
		ServerAddr:     addr,
		Username:       "leak@yandex.ru",
		Password:       "leak-pass",
		Mailbox:        "auto",
		PSK:            "leak-check-psk-0123456789abcdef",
		UsePlainTCP:    true,
		CoalesceWindow: 10 * time.Millisecond,
		SafetyRescan:   200 * time.Millisecond,
	}

	runtime.GC()
	before := runtime.NumGoroutine()

	srv, err := StartServer(context.Background(), cfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	cli, err := Dial(context.Background(), cfg)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("Dial: %v", err)
	}
	_, _ = cli.Write([]byte("hello"))
	buf := make([]byte, 5)
	_, _ = io.ReadFull(cli, buf)

	_ = cli.Close()
	cli.WaitClosed()
	_ = srv.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= before+4 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	after := runtime.NumGoroutine()
	if after > before+6 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", before, after)
	}
}

func TestSeqReorderHasGapAndSkipUIDsRecovery(t *testing.T) {
	r := newSeqReorder()
	if r.HasGap() {
		t.Fatalf("empty reorder should not report gap")
	}
	// Simulate parallel TX lanes committing Seq=3 and Seq=2 before Seq=1.
	ready, err := r.Insert(3, []byte("ccc"))
	if err != nil || len(ready) != 0 || !r.HasGap() {
		t.Fatalf("after seq=3: ready=%d hasGap=%v err=%v", len(ready), r.HasGap(), err)
	}
	ready, err = r.Insert(2, []byte("bbb"))
	if err != nil || len(ready) != 0 || !r.HasGap() {
		t.Fatalf("after seq=2: ready=%d hasGap=%v err=%v", len(ready), r.HasGap(), err)
	}
	ready, err = r.Insert(1, []byte("aaa"))
	if err != nil || r.HasGap() {
		t.Fatalf("after seq=1: hasGap=%v err=%v", r.HasGap(), err)
	}
	if len(ready) != 3 || string(bytes.Join(ready, nil)) != "aaabbbccc" {
		t.Fatalf("unexpected reordered payload: %q", string(bytes.Join(ready, nil)))
	}

	// Verify fetchDraftsStream honors skipUIDs so gap rescans never re-deliver already-processed drafts.
	addr, _, stop := startTestIMAPServer(t, "gap@yandex.ru", "gap-pass")
	defer stop()
	cfg := Config{
		Provider:    ProviderCustom,
		ServerAddr:  addr,
		Username:    "gap@yandex.ru",
		Password:    "gap-pass",
		Mailbox:     "Drafts",
		PSK:         "gap-test-psk-0123456789abcdef",
		UsePlainTCP: true,
	}
	sess, err := connectIMAPSession(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer sess.Close()
	if _, err := sess.selectMailbox(context.Background(), "Drafts"); err != nil {
		t.Fatalf("select: %v", err)
	}
	u1, err := sess.appendDraft(context.Background(), "Drafts", []byte("From: gap@yandex.ru\r\nSubject: D1\r\n\r\nbody1\r\n"), true)
	if err != nil {
		t.Fatalf("append 1: %v", err)
	}
	u2, err := sess.appendDraft(context.Background(), "Drafts", []byte("From: gap@yandex.ru\r\nSubject: D2\r\n\r\nbody2\r\n"), true)
	if err != nil {
		t.Fatalf("append 2: %v", err)
	}
	skip := map[imap.UID]struct{}{u2: {}}
	var seen []imap.UID
	_, _, got, err := sess.fetchDraftsStream(context.Background(), 1, "", false, skip, func(d fetchedDraft) bool {
		seen = append(seen, d.UID)
		return true
	})
	if err != nil || got != 1 || len(seen) != 1 || seen[0] != u1 {
		t.Fatalf("expected only unskipped UID %d, got count=%d seen=%v err=%v", u1, got, seen, err)
	}
}

func TestDeleteJanitorSyncsSnapshotAcrossBatches(t *testing.T) {
	addr, _, stop := startTestIMAPServer(t, "janitor@rambler.ru", "jan-pass")
	defer stop()

	cfg := Config{
		Provider:    ProviderCustom,
		ServerAddr:  addr,
		Username:    "janitor@rambler.ru",
		Password:    "jan-pass",
		Mailbox:     "Drafts",
		PSK:         "janitor-psk-0123456789abcdef",
		UsePlainTCP: true,
	}.Normalized()

	writer, err := connectIMAPSession(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect writer: %v", err)
	}
	defer writer.Close()

	jCtx, jCancel := context.WithCancel(context.Background())
	delCh := make(chan imap.UID, 128)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runDeleteJanitor(jCtx, cfg, "Drafts", delCh)
	}()

	// Batch 1: 32 drafts -> triggers immediate flushBatchSize flush and leaves janitor session open/selected.
	for i := 0; i < 32; i++ {
		uid, aerr := writer.appendDraft(context.Background(), "Drafts", []byte("From: janitor@rambler.ru\r\nSubject: B1\r\n\r\nbody\r\n"), true)
		if aerr != nil {
			t.Fatalf("append batch1[%d]: %v", i, aerr)
		}
		delCh <- uid
	}
	time.Sleep(150 * time.Millisecond)

	// Batch 2: 5 drafts appended AFTER batch 1 flushed on the reused janitor session.
	for i := 0; i < 5; i++ {
		uid, aerr := writer.appendDraft(context.Background(), "Drafts", []byte("From: janitor@rambler.ru\r\nSubject: B2\r\n\r\nbody\r\n"), true)
		if aerr != nil {
			t.Fatalf("append batch2[%d]: %v", i, aerr)
		}
		delCh <- uid
	}

	// Cancel janitor -> drainRemainingAndFinalFlush must NOOP-sync & delete batch 2 on the reused session!
	jCancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("janitor did not exit cleanly")
	}

	check, err := connectIMAPSession(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect check: %v", err)
	}
	defer check.Close()
	sel, err := check.selectMailbox(context.Background(), "Drafts")
	if err != nil {
		t.Fatalf("select check: %v", err)
	}
	if sel.NumMessages != 0 {
		t.Fatalf("expected 0 remaining drafts after 2-batch janitor flush, got %d", sel.NumMessages)
	}
}

func FuzzMailEnvelopeDecode(f *testing.F) {
	key := deriveDirKey("fuzz-psk-0123456789abcdef", "default", "C2S")
	var cid [8]byte
	if valid, err := encodeEnvelope(key, envelope{Flags: FlagSYN | FlagDATA, ConnID: cid, Seq: 1, Timestamp: 1700000000, Payload: []byte("abc")}); err == nil {
		f.Add(valid)
		f.Add(encodeDraftMIME("u@yandex.ru", "Draft 00", valid))
	}
	f.Add([]byte{})
	f.Add([]byte("AM1\x01\x01"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeEnvelope(key, data)
		if raw, ok := decodeDraftMIME(data); ok {
			_, _ = decodeEnvelope(key, raw)
		}
	})
}
