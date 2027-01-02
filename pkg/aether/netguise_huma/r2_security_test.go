package netguise_huma

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

// TestR2NC15ExactAtomicUploadByteCapAndStrictOrdering verifies R2-NC-15:
// Draining contiguous out-of-order chunks accounts for ALL drained bytes atomically in readyBytes
// so pendingBytes + readyBytes NEVER exceeds maxUp, and Read preserves strict FIFO ordering.
func TestR2NC15ExactAtomicUploadByteCapAndStrictOrdering(t *testing.T) {
	const maxUp = 4096
	sess := newServerSess("aabbccddeeff0011", 64, maxUp, 4096)
	defer sess.closeUp()

	// Stage 3 out-of-order chunks seq=1,2,3 (3 * 1024 = 3072B in pending).
	p1 := bytes.Repeat([]byte("1"), 1024)
	p2 := bytes.Repeat([]byte("2"), 1024)
	p3 := bytes.Repeat([]byte("3"), 1024)
	for i, p := range [][]byte{p1, p2, p3} {
		if !sess.pushUpContext(context.Background(), uint32(i+1), p) {
			t.Fatalf("expected OOO seq=%d to fit in 4096B cap", i+1)
		}
	}

	// Deliver seq=0 (1024B) -> drains seq=0..3 (4096B total) atomically into ready!
	p0 := bytes.Repeat([]byte("0"), 1024)
	if !sess.pushUpContext(context.Background(), 0, p0) {
		t.Fatal("expected seq=0 (total 4096B) to succeed")
	}

	// Buffer is now at exact 4096B ceiling in readyBytes; seq=4 (even 1 byte!) MUST be rejected!
	if sess.pushUpContext(context.Background(), 4, []byte("X")) {
		t.Fatal("R2-NC-15 VIOLATION: accepted bytes beyond maxUp after OOO drain!")
	}

	// Read first 2048B -> frees 2048B headroom -> seq=4 (1024B) MUST now succeed and stay strictly ordered!
	st := &srvStream{sess: sess}
	firstHalf := make([]byte, 2048)
	if _, err := io.ReadFull(st, firstHalf); err != nil {
		t.Fatalf("ReadFull firstHalf: %v", err)
	}
	wantFirst := append(append([]byte(nil), p0...), p1...)
	if !bytes.Equal(firstHalf, wantFirst) {
		t.Fatal("R2-NC-15: first half ordering mismatch")
	}

	p4 := bytes.Repeat([]byte("4"), 1024)
	if !sess.pushUpContext(context.Background(), 4, p4) {
		t.Fatal("expected seq=4 to fit after Read freed 2048B")
	}

	rest := make([]byte, 3072)
	if _, err := io.ReadFull(st, rest); err != nil {
		t.Fatalf("ReadFull rest: %v", err)
	}
	wantRest := append(append(append([]byte(nil), p2...), p3...), p4...)
	if !bytes.Equal(rest, wantRest) {
		t.Fatal("R2-NC-15: second half strict FIFO ordering mismatch")
	}
}

// TestR2NC22PostCloseRejectEofEvictAndReadDeadline verifies R2-NC-22:
//  1. pushUpContext rejects frames after closeUp() and frees pending buffer.
//  2. eofFlag==1 evicts the session from srv.sessions immediately.
//  3. srvStream.SetReadDeadline unblocks blocked Read with os.ErrDeadlineExceeded.
func TestR2NC22PostCloseRejectEofEvictAndReadDeadline(t *testing.T) {
	// 1. Post-close pushUpContext rejection
	sess := newServerSess("0011223344556677", 64, 4096, 4096)
	if !sess.pushUpContext(context.Background(), 1, bytes.Repeat([]byte("Z"), 512)) {
		t.Fatal("expected initial OOO chunk to buffer")
	}
	sess.closeUp()
	if sess.pushUpContext(context.Background(), 0, []byte("after-close")) {
		t.Fatal("R2-NC-22 VIOLATION: pushUpContext accepted data after closeUp()!")
	}
	sess.inMu.Lock()
	pendLen := len(sess.pending)
	sess.inMu.Unlock()
	if pendLen != 0 {
		t.Fatalf("R2-NC-22: closeUp did not clear pending OOO map (len=%d)", pendLen)
	}

	// 2. srvStream.SetReadDeadline unblocks with os.ErrDeadlineExceeded
	sess2 := newServerSess("1122334455667788", 64, 4096, 4096)
	defer sess2.closeUp()
	st2 := &srvStream{sess: sess2}
	_ = st2.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 16)
	t0 := time.Now()
	_, err := st2.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("R2-NC-22: expected os.ErrDeadlineExceeded, got %v", err)
	}
	if time.Since(t0) > 1*time.Second {
		t.Fatal("R2-NC-22: SetReadDeadline took too long to unblock")
	}

	// 3. Closing server stream -> next poll emits eofFlag==1 and evicts session from srv.sessions immediately!
	const psk = "r2-nc-22-huma-eof-evict-psk"
	streamClosed := make(chan struct{})
	var closeOnce sync.Once
	srv := NewServerWithOptions(psk, ServerOptions{}, func(st io.ReadWriteCloser) {
		_ = st.Close()
		closeOnce.Do(func() { close(streamClosed) })
	})
	defer srv.Close()

	c2s, _ := deriveDirectionalAEADs(psk)
	sid := make([]byte, 8)
	_, _ = rand.Read(sid)

	sendFrame := func(op byte, seq uint32, data []byte) {
		plain := buildCookiePlaintext(sid, op, seq, time.Now().Unix(), data, 64)
		nonce := make([]byte, xchachaNonceSize)
		_, _ = rand.Read(nonce)
		ct := c2s.Seal(nonce, nonce, plain, nil)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", "session_ctx="+base64.RawURLEncoding.EncodeToString(ct))
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
	}

	sendFrame(1, 0, []byte("hello"))
	select {
	case <-streamClosed:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for onStream")
	}

	// Poll downlink (op=0) -> emits eofFlag==1 and immediately evicts closed session from srv.sessions!
	sendFrame(0, 1, nil)
	srv.mu.Lock()
	afterEOF := len(srv.sessions)
	srv.mu.Unlock()
	if afterEOF != 0 {
		t.Fatalf("R2-NC-22 VIOLATION: eofFlag==1 did not evict session from srv.sessions (len=%d)", afterEOF)
	}
}
