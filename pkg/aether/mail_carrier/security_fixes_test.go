package mail_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTR05TryPushNonBlockingAndEviction(t *testing.T) {
	q := newByteQueue(1024)
	if err := q.TryPush(make([]byte, 700)); err != nil {
		t.Fatalf("first TryPush: %v", err)
	}
	if err := q.TryPush(make([]byte, 700)); err != errQueueFull {
		t.Fatalf("TR-05: expected errQueueFull without blocking, got %v", err)
	}
}

func TestTR06SeqReorderByteCap(t *testing.T) {
	r := newSeqReorderWithLimit(4096)
	// Insert out-of-order seqs 2..10 of 1024B each (well within maxSpan=2048!)
	// Must trip errReorderOverflow at 4096B byte ceiling!
	for seq := uint64(2); seq <= 5; seq++ {
		if _, err := r.Insert(seq, make([]byte, 1024)); err != nil {
			t.Fatalf("seq %d unexpectedly failed: %v", seq, err)
		}
	}
	if _, err := r.Insert(6, make([]byte, 1024)); err != errReorderOverflow {
		t.Fatalf("TR-06 VIOLATION: expected errReorderOverflow at 4096B cap, got %v", err)
	}
	// Delivering seq=1 drains pending and frees byte budget cleanly.
	ready, err := r.Insert(1, make([]byte, 512))
	if err != nil || len(ready) != 5 {
		t.Fatalf("expected 5 drained chunks after seq=1, got len=%d err=%v", len(ready), err)
	}
	if _, err := r.Insert(8, make([]byte, 2048)); err != nil {
		t.Fatalf("expected byte budget reclaimed after drain, got %v", err)
	}
}

func TestTR07TimestampFreshnessAndNonSeq1Rejected(t *testing.T) {
	now := time.Unix(1750000000, 0)
	if !isEnvelopeTimestampFresh(now.Unix(), now, maxEnvelopeClockSkew) {
		t.Fatal("fresh timestamp rejected")
	}
	if !isEnvelopeTimestampFresh(now.Unix()-299, now, maxEnvelopeClockSkew) {
		t.Fatal("within-skew timestamp rejected")
	}
	if isEnvelopeTimestampFresh(now.Unix()-301, now, maxEnvelopeClockSkew) {
		t.Fatal("TR-07: stale >5m timestamp accepted")
	}
	if isEnvelopeTimestampFresh(now.Unix()+301, now, maxEnvelopeClockSkew) {
		t.Fatal("TR-07: future >5m timestamp accepted")
	}
	if isEnvelopeTimestampFresh(0, now, maxEnvelopeClockSkew) {
		t.Fatal("TR-07: zero timestamp accepted")
	}
	// MinInt64 edge case
	minWrapTS := now.Unix() ^ math.MinInt64
	if isEnvelopeTimestampFresh(minWrapTS, now, maxEnvelopeClockSkew) {
		t.Fatal("TR-07: MinInt64 wraparound timestamp accepted")
	}

	// End-to-end: injecting a fresh valid-MAC Seq=2 draft (without Seq=1) MUST NOT create a serverConn!
	addr, _, stop := startTestIMAPServer(t, "seqcheck@yandex.ru", "pass-seq")
	defer stop()

	cfg := Config{
		Provider:       ProviderCustom,
		ServerAddr:     addr,
		Username:       "seqcheck@yandex.ru",
		Password:       "pass-seq",
		Mailbox:        "auto",
		Channel:        "seqtest",
		PSK:            "tr07-seq-check-psk-0123456789abcdef",
		UsePlainTCP:    true,
		CoalesceWindow: 10 * time.Millisecond,
		SafetyRescan:   150 * time.Millisecond,
	}
	var streams atomic.Int32
	srv, err := StartServer(context.Background(), cfg, func(st io.ReadWriteCloser) {
		streams.Add(1)
		_ = st.Close()
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// Append a valid-MAC Seq=2 draft AND a stale Seq=1 draft directly to srv.RxFolder()!
	sess, err := connectIMAPSession(context.Background(), cfg.Normalized())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	c2sKey := deriveDirKey(cfg.PSK, cfg.Channel, "C2S")
	pref := subjectTagPrefix(c2sKey, "C2S")
	var cid1, cid2 [8]byte
	_, _ = rand.Read(cid1[:])
	_, _ = rand.Read(cid2[:])

	// 1. Fresh Seq=2 (no Seq=1)
	rawSeq2, _ := encodeEnvelope(c2sKey, envelope{Flags: FlagDATA, ConnID: cid1, Seq: 2, Timestamp: time.Now().Unix(), Payload: []byte("no-syn")})
	_, _ = sess.appendDraft(context.Background(), srv.RxFolder(), encodeDraftMIME(cfg.Username, formatDraftSubject(pref, cid1, 2), rawSeq2), false)

	// 2. Stale Seq=1 (10 minutes old)
	rawStale, _ := encodeEnvelope(c2sKey, envelope{Flags: FlagSYN | FlagDATA, ConnID: cid2, Seq: 1, Timestamp: time.Now().Add(-10 * time.Minute).Unix(), Payload: []byte("stale")})
	_, _ = sess.appendDraft(context.Background(), srv.RxFolder(), encodeDraftMIME(cfg.Username, formatDraftSubject(pref, cid2, 1), rawStale), false)

	time.Sleep(400 * time.Millisecond)
	if streams.Load() != 0 {
		t.Fatalf("TR-07 VIOLATION: stale or non-Seq-1 draft created %d server streams!", streams.Load())
	}
}

func TestTR11UsePlainTCPRejectedOnNonLoopback(t *testing.T) {
	cfg := Config{
		Provider:    ProviderCustom,
		ServerAddr:  "imap.yandex.ru:993",
		Username:    "u@yandex.ru",
		Password:    "pass",
		PSK:         "some-secret-psk-1234567890",
		UsePlainTCP: true,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("TR-11: Config.Validate allowed UsePlainTCP on non-loopback host")
	}
	// Even bypassing Validate(), dialRawConn must refuse UsePlainTCP for non-loopback hosts!
	_, err := dialRawConn(context.Background(), Config{
		ServerAddr:  "198.51.100.10:143",
		UsePlainTCP: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "UsePlainTCP") {
		t.Fatalf("TR-11: dialRawConn did not refuse UsePlainTCP for non-loopback host, got err=%v", err)
	}
}

func TestTR15ProxyRedactionAndHTTPConnectBufferedBytes(t *testing.T) {
	// 1. Malformed proxy URL with credentials must NOT leak password in error!
	_, err := dialViaProxy(context.Background(), "http://alice:SuperSecretPass99@bad host:8080/x", "imap.yandex.ru:993", nil)
	if err == nil {
		t.Fatal("expected error for malformed proxy URL")
	}
	if strings.Contains(err.Error(), "SuperSecretPass99") {
		t.Fatalf("TR-15 VIOLATION: proxy password leaked in error string: %v", err)
	}

	// 2. HTTP CONNECT proxy pipelining server greeting right after 200 OK headers -> buffered bytes preserved!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, rerr := http.ReadRequest(br)
		if rerr != nil || req.Method != http.MethodConnect {
			return
		}
		// Write 200 OK + immediate pipelined IMAP greeting in one TCP write!
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n* OK IMAP4rev1 Ready\r\n"))
		time.Sleep(100 * time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialViaProxy(ctx, "http://"+ln.Addr().String(), "127.0.0.1:143", (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatalf("dialViaProxy HTTP CONNECT: %v", err)
	}
	defer conn.Close()
	got := make([]byte, len("* OK IMAP4rev1 Ready\r\n"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TR-15: lost buffered greeting bytes after HTTP CONNECT: %v", err)
	}
	if string(got) != "* OK IMAP4rev1 Ready\r\n" {
		t.Fatalf("unexpected buffered bytes: %q", string(got))
	}
}

func TestTR17MaskedEnvelopeAndStealthFolders(t *testing.T) {
	key := deriveDirKey("tr17-stealth-psk-0123456789abcdef", "chan", "C2S")
	var cid [8]byte
	_, _ = rand.Read(cid[:])
	envBytes, err := encodeEnvelope(key, envelope{
		Flags:     FlagSYN | FlagDATA,
		ConnID:    cid,
		Seq:       1,
		Timestamp: time.Now().Unix(),
		Payload:   []byte("stealth-payload"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(envBytes, []byte("AM1\x01")) {
		t.Fatal("TR-17: encodeEnvelope still emits cleartext AM1\\x01 prefix!")
	}
	b64 := base64.StdEncoding.EncodeToString(envBytes)
	if strings.HasPrefix(b64, "QU0xAQ") {
		t.Fatal("TR-17: base64 envelope still starts with static QU0xAQ fingerprint!")
	}
	dec, err := decodeEnvelope(key, envBytes)
	if err != nil || string(dec.Payload) != "stealth-payload" {
		t.Fatalf("decodeEnvelope v2 roundtrip failed: err=%v payload=%q", err, dec.Payload)
	}

	c2s, s2c := dedicatedFolderNamesForConfig(Config{PSK: "secret", Channel: "default", StealthFolders: true})
	if strings.Contains(strings.ToLower(c2s), "aether") || strings.Contains(strings.ToLower(s2c), "aether") {
		t.Fatalf("TR-17: stealth folders contain static Aether literal: c2s=%q s2c=%q", c2s, s2c)
	}
}
