package helix_crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"proto-lab/pkg/fep"
)

type recordCountingConn struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (c *recordCountingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *recordCountingConn) Unwrap() io.ReadWriteCloser {
	return c.Conn
}

func (c *recordCountingConn) WriteLens() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]int, len(c.writes))
	copy(out, c.writes)
	return out
}

type mockOuterPQConn struct {
	net.Conn
	ekm     []byte
	outerPQ bool
}

func (m *mockOuterPQConn) HelixChannelBinding() ([]byte, error) {
	return m.ekm, nil
}

func (m *mockOuterPQConn) HelixOuterPQ() bool {
	return m.outerPQ
}

func (m *mockOuterPQConn) Unwrap() io.ReadWriteCloser {
	return m.Conn
}

func boolPtr(v bool) *bool { return &v }

func TestHLC8CompactRoundTripBurstSizeAndFoldedPayload(t *testing.T) {
	psk := "hlc8-test-psk-0123456789abcdef0123456789abcdef"
	seed, err := GenerateServerStaticSeed()
	if err != nil {
		t.Fatal(err)
	}
	spub, err := DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ekm := make([]byte, 32)
	_, _ = rand.Read(ekm)

	cliRaw, srvRaw := net.Pipe()
	defer cliRaw.Close()
	defer srvRaw.Close()

	// Wrap with OuterPQProvider + ChannelBindingProvider (PQ outer TLS 1.3 X25519MLKEM768)
	cliPQ := &mockOuterPQConn{Conn: cliRaw, ekm: ekm, outerPQ: true}
	srvPQ := &mockOuterPQConn{Conn: srvRaw, ekm: ekm, outerPQ: true}
	cliRec := &recordCountingConn{Conn: cliPQ}
	srvRec := &recordCountingConn{Conn: srvPQ}

	cliAttach := []byte("opAttachV2-compact-29-bytes!!")
	srvAttachOK := []byte("opAttachOKV2-19byt!")

	rc := fep.NewReplayCache()
	srvErrCh := make(chan error, 1)
	var srvSt *Stream
	go func() {
		var serr error
		srvSt, serr = ServerHandshake(srvRec, psk, rc, Options{
			ServerStaticSeed:         seed,
			RequireExplicitServerKey: true,
			StealthProfile:           "balanced",
			OnHandshakePayload: func(in []byte) ([]byte, error) {
				if !bytes.Equal(in, cliAttach) {
					return nil, errors.New("unexpected cli attach payload")
				}
				return srvAttachOK, nil
			},
		})
		srvErrCh <- serr
	}()

	cliSt, err := ClientHandshake(cliRec, psk, Options{
		ServerStaticPub:          spub,
		RequireExplicitServerKey: true,
		StealthProfile:           "balanced",
		HandshakePayload:         cliAttach,
	})
	if err != nil {
		t.Fatalf("client HLC8 handshake failed: %v", err)
	}
	if serr := <-srvErrCh; serr != nil {
		t.Fatalf("server HLC8 handshake failed: %v", serr)
	}
	defer cliSt.Close()
	defer srvSt.Close()

	if !strings.Contains(cliSt.Info().PQAlgo, "HLC8-Compact") || !strings.Contains(srvSt.Info().PQAlgo, "HLC8-Compact") {
		t.Fatalf("expected HLC8-Compact PQAlgo, got cli=%q srv=%q", cliSt.Info().PQAlgo, srvSt.Info().PQAlgo)
	}
	if !cliSt.Info().ChannelBound || !srvSt.Info().ChannelBound {
		t.Fatalf("expected ChannelBound=true")
	}
	if !bytes.Equal(cliSt.ChannelBinding(), ekm) || !bytes.Equal(srvSt.ChannelBinding(), ekm) {
		t.Fatalf("expected ChannelBinding() to return negotiated EKM copy")
	}
	if !bytes.Equal(cliSt.PeerHandshakePayload(), srvAttachOK) {
		t.Fatalf("cli peer payload mismatch: got %q want %q", cliSt.PeerHandshakePayload(), srvAttachOK)
	}
	if !bytes.Equal(srvSt.PeerHandshakePayload(), cliAttach) {
		t.Fatalf("srv peer payload mismatch: got %q want %q", srvSt.PeerHandshakePayload(), cliAttach)
	}

	// Verify exact compact Chrome HTTP/2 handshake burst sizes (+17B TLS 1.3 record overhead per write)
	cliWrites := cliRec.WriteLens()
	srvWrites := srvRec.WriteLens()
	cliTLSBurst := 0
	for _, w := range cliWrites {
		cliTLSBurst += w + 17
	}
	srvTLSBurst := 0
	for _, w := range srvWrites {
		srvTLSBurst += w + 17
	}
	t.Logf("HLC8 Client writes=%v (TLS burst=%dB) | Server writes=%v (TLS burst=%dB)", cliWrites, cliTLSBurst, srvWrites, srvTLSBurst)
	if len(cliWrites) != 3 || cliTLSBurst > 420 {
		t.Fatalf("unexpected HLC8 client burst: writes=%v tlsBurst=%dB (want 3 records <=420B)", cliWrites, cliTLSBurst)
	}
	if len(srvWrites) != 3 || srvTLSBurst > 340 {
		t.Fatalf("unexpected HLC8 server burst: writes=%v tlsBurst=%dB (want 3 records <=340B)", srvWrites, srvTLSBurst)
	}

	// Verify full-duplex encrypted traffic + SPQR shards work seamlessly on HLC8 stream
	msg := bytes.Repeat([]byte("hello-hlc8-compact-v75!"), 128)
	go func() {
		_, _ = cliSt.Write(msg)
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(srvSt, got); err != nil {
		t.Fatalf("srv read failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload mismatch after HLC8")
	}
}

func TestHLC8FailClosedWithoutEKMAndOnMismatch(t *testing.T) {
	psk := "hlc8-failclosed-psk-0123456789abcdef"
	ekmCli := bytes.Repeat([]byte{0xA5}, 32)
	ekmWrong := bytes.Repeat([]byte{0x5A}, 32)

	// Case 1: Server has NO EKM -> MUST fail closed with ErrCompactRequiresEKM
	cliRaw, srvRaw := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(srvRaw, psk, fep.NewReplayCache(), Options{ChannelBinding: nil, OuterPQ: boolPtr(true)})
		srvRaw.Close()
		errCh <- err
	}()
	_, cliErr := ClientHandshake(cliRaw, psk, Options{ChannelBinding: ekmCli, OuterPQ: boolPtr(true)})
	cliRaw.Close()
	srvErr := <-errCh
	if !errors.Is(srvErr, ErrCompactRequiresEKM) {
		t.Fatalf("expected ErrCompactRequiresEKM when server lacks EKM, got srvErr=%v cliErr=%v", srvErr, cliErr)
	}

	// Case 2: Server has mismatched EKM (MITM) -> MUST fail auth
	cliRaw2, srvRaw2 := net.Pipe()
	errCh2 := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(srvRaw2, psk, fep.NewReplayCache(), Options{ChannelBinding: ekmWrong, OuterPQ: boolPtr(true)})
		srvRaw2.Close()
		errCh2 <- err
	}()
	_, _ = ClientHandshake(cliRaw2, psk, Options{ChannelBinding: ekmCli, OuterPQ: boolPtr(true)})
	cliRaw2.Close()
	if serr2 := <-errCh2; serr2 == nil {
		t.Fatalf("expected HLC8 auth failure on mismatched EKM")
	}

	// Case 3: DisableCompactInit forces full HLX8 seamlessly against same server
	cliRaw3, srvRaw3 := net.Pipe()
	defer cliRaw3.Close()
	defer srvRaw3.Close()
	errCh3 := make(chan error, 1)
	var srvSt3 *Stream
	go func() {
		var err error
		srvSt3, err = ServerHandshake(srvRaw3, psk, fep.NewReplayCache(), Options{ChannelBinding: ekmCli, OuterPQ: boolPtr(true)})
		errCh3 <- err
	}()
	cliSt3, err := ClientHandshake(cliRaw3, psk, Options{ChannelBinding: ekmCli, OuterPQ: boolPtr(true), DisableCompactInit: true})
	if err != nil {
		t.Fatalf("HLX8 fallback failed: %v", err)
	}
	if err := <-errCh3; err != nil {
		t.Fatalf("server HLX8 fallback failed: %v", err)
	}
	defer cliSt3.Close()
	defer srvSt3.Close()
	if !strings.Contains(cliSt3.Info().PQAlgo, "X-Wing") {
		t.Fatalf("expected full HLX8 X-Wing when DisableCompactInit=true, got %q", cliSt3.Info().PQAlgo)
	}
}

func TestM06ClassicalOuterEKMForcesHLX8AndRejectsHLC8(t *testing.T) {
	const psk = "m06-classical-outer-ekm-forces-hlx8-psk-2026"
	seed, err := GenerateServerStaticSeed()
	if err != nil {
		t.Fatal(err)
	}
	spub, err := DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ekm := make([]byte, 32)
	_, _ = rand.Read(ekm)

	// 1. Classical outer TLS (OuterPQProvider.HelixOuterPQ() == false): client MUST fall back to
	//    full HLX8 (inner Kemeleon ML-KEM-768) while preserving RFC 5705 EKM ChannelBinding!
	{
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()
		cConn := &mockOuterPQConn{Conn: cRaw, ekm: ekm, outerPQ: false}
		sConn := &mockOuterPQConn{Conn: sRaw, ekm: ekm, outerPQ: false}

		srvErr := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, serr = ServerHandshake(sConn, psk, fep.NewReplayCache(), Options{
				ServerStaticSeed:         seed,
				RequireExplicitServerKey: true,
			})
			srvErr <- serr
		}()
		cliSt, cerr := ClientHandshake(cConn, psk, Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
		})
		if cerr != nil {
			t.Fatalf("M-06 classical outer EKM client handshake failed: %v", cerr)
		}
		if serr := <-srvErr; serr != nil {
			t.Fatalf("M-06 classical outer EKM server handshake failed: %v", serr)
		}
		defer cliSt.Close()
		defer srvSt.Close()
		if !strings.Contains(cliSt.Info().PQAlgo, "X-Wing") || !strings.Contains(srvSt.Info().PQAlgo, "X-Wing") {
			t.Fatalf("M-06 PQ DOWNGRADE: classical outer TLS selected %q/%q instead of full HLX8 X-Wing!",
				cliSt.Info().PQAlgo, srvSt.Info().PQAlgo)
		}
		if !cliSt.Info().ChannelBound || !srvSt.Info().ChannelBound {
			t.Fatalf("expected ChannelBound=true on EKM-bound HLX8 fallback")
		}
	}

	// 2. Provider with ChannelBindingProvider ONLY (no OuterPQProvider, Options.OuterPQ == nil):
	//    MUST fail closed to full HLX8 (never assume outer PQ!).
	{
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()
		cConn := &mockEKMConn{ReadWriteCloser: cRaw, ekm: ekm}
		sConn := &mockEKMConn{ReadWriteCloser: sRaw, ekm: ekm}

		srvErr := make(chan error, 1)
		var srvSt *Stream
		go func() {
			var serr error
			srvSt, serr = ServerHandshake(sConn, psk, fep.NewReplayCache(), Options{})
			srvErr <- serr
		}()
		cliSt, cerr := ClientHandshake(cConn, psk, Options{})
		if cerr != nil {
			t.Fatalf("M-06 no-OuterPQProvider client failed: %v", cerr)
		}
		if serr := <-srvErr; serr != nil {
			t.Fatalf("M-06 no-OuterPQProvider server failed: %v", serr)
		}
		defer cliSt.Close()
		defer srvSt.Close()
		if !strings.Contains(cliSt.Info().PQAlgo, "X-Wing") {
			t.Fatalf("M-06 FAIL-CLOSED VIOLATION: omitted OuterPQProvider selected %q instead of HLX8!", cliSt.Info().PQAlgo)
		}
	}

	// 3. Malicious/misconfigured client sends HLC8 over a classical outer TLS connection:
	//    Server MUST reject HLC8 fail-closed with ErrCompactRequiresOuterPQ!
	for _, tc := range []struct {
		name    string
		wrapSrv func(net.Conn) io.ReadWriteCloser
		srvOpts Options
	}{
		{
			name:    "OuterPQProvider_false",
			wrapSrv: func(c net.Conn) io.ReadWriteCloser { return &mockOuterPQConn{Conn: c, ekm: ekm, outerPQ: false} },
			srvOpts: Options{},
		},
		{
			name:    "Options_OuterPQ_false",
			wrapSrv: func(c net.Conn) io.ReadWriteCloser { return c },
			srvOpts: Options{ChannelBinding: ekm, OuterPQ: boolPtr(false)},
		},
		{
			name:    "No_OuterPQProvider",
			wrapSrv: func(c net.Conn) io.ReadWriteCloser { return &mockEKMConn{ReadWriteCloser: c, ekm: ekm} },
			srvOpts: Options{},
		},
		{
			name:    "Server_DisableCompactInit",
			wrapSrv: func(c net.Conn) io.ReadWriteCloser { return &mockOuterPQConn{Conn: c, ekm: ekm, outerPQ: true} },
			srvOpts: Options{DisableCompactInit: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cRaw, sRaw := net.Pipe()
			srvErr := make(chan error, 1)
			go func() {
				_, serr := ServerHandshake(tc.wrapSrv(sRaw), psk, fep.NewReplayCache(), tc.srvOpts)
				_ = sRaw.Close()
				srvErr <- serr
			}()
			_, cliErr := ClientHandshake(cRaw, psk, Options{
				ChannelBinding: ekm,
				OuterPQ:        boolPtr(true), // force client to emit HLC8
			})
			_ = cRaw.Close()
			serr := <-srvErr
			if !errors.Is(serr, ErrCompactRequiresOuterPQ) {
				t.Fatalf("M-06 (%s): expected server ErrCompactRequiresOuterPQ, got srvErr=%v cliErr=%v", tc.name, serr, cliErr)
			}
		})
	}
}
