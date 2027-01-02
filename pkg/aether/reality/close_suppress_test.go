package reality

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"proto-lab/pkg/common"
)

type closeNotifyWireRecorder struct {
	net.Conn
	closing      atomic.Bool
	mu           sync.Mutex
	preClose     []byte
	postClose    []byte
	postWriteCnt int
}

func (r *closeNotifyWireRecorder) Write(p []byte) (int, error) {
	if r.closing.Load() {
		r.mu.Lock()
		r.postClose = append(r.postClose, p...)
		r.postWriteCnt++
		r.mu.Unlock()
	} else {
		r.mu.Lock()
		r.preClose = append(r.preClose, p...)
		r.mu.Unlock()
	}
	return r.Conn.Write(p)
}

func (r *closeNotifyWireRecorder) PostCloseBytes() ([]byte, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.postClose...), r.postWriteCnt
}

func countTLSAlertRecords(raw []byte) int {
	alerts := 0
	for len(raw) >= 5 {
		recType := raw[0]
		recLen := int(raw[3])<<8 | int(raw[4])
		if recType == 0x15 {
			alerts++
		}
		if 5+recLen > len(raw) {
			break
		}
		raw = raw[5+recLen:]
	}
	return alerts
}

// TestWrapNoCloseNotifyControlAndTLS12AlertSuppression proves:
//  1. Unwrapped uconn.Close() emits a TLS alert record (0x15 in TLS 1.2, 24B encrypted 0x17 in TLS 1.3).
//  2. WrapNoCloseNotify(uconn).Close() emits ZERO bytes and ZERO TLS alert (0x15 or encrypted 0x17) records.
//  3. WrapNoCloseNotify(nil) returns nil cleanly, Close() is idempotent, and CloseWrite() is NOT exposed.
func TestWrapNoCloseNotifyControlAndTLS12AlertSuppression(t *testing.T) {
	if WrapNoCloseNotify(nil) != nil {
		t.Fatal("expected WrapNoCloseNotify(nil) == nil")
	}

	cert, err := common.GenerateSelfSignedCert("closenotify-test.example")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	runCase := func(t *testing.T, maxVer uint16, wrapped bool) ([]byte, int) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer raw.Close()
			sc := tls.Server(raw, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   maxVer,
			})
			if herr := sc.Handshake(); herr != nil {
				return
			}
			buf := make([]byte, 32)
			_, _ = sc.Read(buf)
			_, _ = sc.Write([]byte("OK"))
			_, _ = io.Copy(io.Discard, sc)
		}()

		rawCli, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		rec := &closeNotifyWireRecorder{Conn: rawCli}
		uconn := utls.UClient(rec, &utls.Config{
			ServerName:                  "closenotify-test.example",
			InsecureSkipVerify:          true,
			DynamicRecordSizingDisabled: true,
		}, utls.HelloChrome_133)
		if err := uconn.Handshake(); err != nil {
			_ = rawCli.Close()
			t.Fatalf("uconn.Handshake: %v", err)
		}

		var c net.Conn = uconn
		if wrapped {
			c = WrapNoCloseNotify(uconn)
			if _, hasCW := c.(interface{ CloseWrite() error }); hasCW {
				t.Fatal("noCloseNotifyConn must NOT expose CloseWrite() (would emit alertCloseNotify)")
			}
		}

		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := make([]byte, 2)
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}

		rec.closing.Store(true)
		_ = c.Close()
		_ = c.Close() // idempotent second Close

		if wrapped {
			if _, werr := c.Write([]byte("after-close")); werr == nil {
				t.Fatal("expected Write after Close to fail")
			}
		}
		<-srvDone
		return rec.PostCloseBytes()
	}

	// Control: unwrapped uconn.Close() on TLS 1.3 emits encrypted CloseNotify alert record!
	rawPost13, _ := runCase(t, tls.VersionTLS13, false)
	if len(rawPost13) == 0 {
		t.Fatal("control check failed: expected unwrapped TLS 1.3 uconn.Close() to emit CloseNotify bytes")
	}

	// Control: unwrapped uconn.Close() on TLS 1.2 emits plaintext 0x15 TLS alert record!
	rawPost12, _ := runCase(t, tls.VersionTLS12, false)
	if countTLSAlertRecords(rawPost12) == 0 {
		t.Fatalf("control check failed: expected unwrapped TLS 1.2 uconn.Close() to emit 0x15 alert record, got %x", rawPost12)
	}

	// Wrapped TLS 1.3: ZERO bytes and ZERO alert records on Close()!
	wrapPost13, wrapWrites13 := runCase(t, tls.VersionTLS13, true)
	if len(wrapPost13) != 0 || wrapWrites13 != 0 || countTLSAlertRecords(wrapPost13) != 0 {
		t.Fatalf("P0-2b VIOLATION (TLS 1.3): WrapNoCloseNotify wrote %d bytes (%d writes, %x) on Close()",
			len(wrapPost13), wrapWrites13, wrapPost13)
	}

	// Wrapped TLS 1.2: ZERO bytes and ZERO 0x15 alert records on Close()!
	wrapPost12, wrapWrites12 := runCase(t, tls.VersionTLS12, true)
	if len(wrapPost12) != 0 || wrapWrites12 != 0 || countTLSAlertRecords(wrapPost12) != 0 {
		t.Fatalf("P0-2b VIOLATION (TLS 1.2): WrapNoCloseNotify wrote %d bytes (%d writes, %x) on Close()",
			len(wrapPost12), wrapWrites12, wrapPost12)
	}
}

// TestRealityDialSuppressesCloseNotifyAndPreservesEKMAndOuterPQ verifies end-to-end on
// reality.DialRealityWithOptions that:
//  1. Zero TLS alert records (and zero bytes) leave the client socket on Close().
//  2. reality.ExportKeyingMaterial() succeeds through WrapNoCloseNotify and matches the server EKM.
//  3. reality.IsOuterPQConn() accurately reports true for PQ X25519MLKEM768 and false for Classical X25519.
func TestRealityDialSuppressesCloseNotifyAndPreservesEKMAndOuterPQ(t *testing.T) {
	const psk = "p0-2b-reality-close-suppress-psk"
	const sni = "closenotify-reality.example"

	for _, tc := range []struct {
		name           string
		disableOuterPQ bool
		wantPQ         bool
	}{
		{"OuterPQ-X25519MLKEM768", false, true},
		{"Classical-X25519", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := common.GenerateSelfSignedCert(sni)
			if err != nil {
				t.Fatalf("GenerateSelfSignedCert: %v", err)
			}
			donorLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer donorLn.Close()
			go func() {
				for {
					c, aerr := donorLn.Accept()
					if aerr != nil {
						return
					}
					go func(raw net.Conn) {
						defer raw.Close()
						sc := tls.Server(raw, &tls.Config{
							Certificates: []tls.Certificate{cert},
							MinVersion:   tls.VersionTLS13,
							NextProtos:   []string{"h2", "http/1.1"},
						})
						_ = sc.Handshake()
					}(c)
				}
			}()

			rawLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			rl := NewListenerWithOptions(rawLn, cert, psk, donorLn.Addr().String(), nil, ListenerOptions{
				AllowedSNIs:              []string{sni},
				SkipInitialProbe:         true,
				AllowPrivateDonorForTest: true,
				DisableTrafficProbe:      true,
			})
			defer rl.Close()

			srvEKMCh := make(chan []byte, 1)
			srvPQCh := make(chan bool, 1)
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				sc, aerr := rl.Accept()
				if aerr != nil {
					return
				}
				defer sc.Close()
				if ekm, eerr := ExportKeyingMaterial(sc, DefaultEKMLabel, nil, 32); eerr == nil {
					srvEKMCh <- ekm
				}
				srvPQCh <- IsOuterPQConn(sc)
				buf := make([]byte, 16)
				n, rerr := sc.Read(buf)
				if rerr == nil && n > 0 {
					_, _ = sc.Write(buf[:n])
				}
				_, _ = io.Copy(io.Discard, sc)
			}()

			var rec *closeNotifyWireRecorder
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cliConn, err := DialRealityWithOptions(ctx, rawLn.Addr().String(), sni, psk, true, DialOptions{
				OSProfile:      OSProfileDesktop,
				DisableOuterPQ: tc.disableOuterPQ,
				WrapWireConn: func(raw net.Conn, _ WireDialInfo) net.Conn {
					rec = &closeNotifyWireRecorder{Conn: raw}
					return rec
				},
			})
			if err != nil {
				t.Fatalf("DialRealityWithOptions: %v", err)
			}

			// Verify EKM and IsOuterPQConn work seamlessly through WrapNoCloseNotify!
			cliEKM, err := ExportKeyingMaterial(cliConn, DefaultEKMLabel, nil, 32)
			if err != nil {
				_ = cliConn.Close()
				t.Fatalf("ExportKeyingMaterial(cliConn): %v", err)
			}
			if gotPQ := IsOuterPQConn(cliConn); gotPQ != tc.wantPQ {
				_ = cliConn.Close()
				t.Fatalf("IsOuterPQConn(cliConn) = %v, want %v", gotPQ, tc.wantPQ)
			}
			if cs, ok := cliConn.(interface{ ConnectionState() utls.ConnectionState }); !ok || !cs.ConnectionState().HandshakeComplete {
				_ = cliConn.Close()
				t.Fatalf("ConnectionState() missing or incomplete")
			}
			// ZTB v2 TierBridge & h2connect symmetry regression guard: WrapNoCloseNotify MUST match
			// raw *utls.UConn by implementing NEITHER HelixChannelBinding() NOR HelixOuterPQ();
			// both remain strictly opt-in via WrapEKMConn(cliConn).
			if _, hasCB := cliConn.(interface{ HelixChannelBinding() ([]byte, error) }); hasCB {
				_ = cliConn.Close()
				t.Fatalf("WrapNoCloseNotify must NOT implement HelixChannelBinding() directly (breaks ZTB v2 TierBridge)")
			}
			if _, hasOPQ := cliConn.(interface{ HelixOuterPQ() bool }); hasOPQ {
				_ = cliConn.Close()
				t.Fatalf("WrapNoCloseNotify must NOT implement HelixOuterPQ() directly (breaks h2connect HLC9 symmetry)")
			}
			ekmWrapped := WrapEKMConn(cliConn)
			cbProvider, hasCB := ekmWrapped.(interface{ HelixChannelBinding() ([]byte, error) })
			if !hasCB {
				_ = cliConn.Close()
				t.Fatalf("WrapEKMConn(WrapNoCloseNotify) must implement HelixChannelBinding()")
			}
			if wrappedCB, cbErr := cbProvider.HelixChannelBinding(); cbErr != nil || !bytes.Equal(wrappedCB, cliEKM) {
				_ = cliConn.Close()
				t.Fatalf("WrapEKMConn(WrapNoCloseNotify).HelixChannelBinding() mismatch: err=%v got=%x want=%x", cbErr, wrappedCB, cliEKM)
			}
			pqProvider, hasOPQ := ekmWrapped.(interface{ HelixOuterPQ() bool })
			if !hasOPQ || pqProvider.HelixOuterPQ() != tc.wantPQ {
				_ = cliConn.Close()
				t.Fatalf("WrapEKMConn(WrapNoCloseNotify).HelixOuterPQ() mismatch: ok=%v want=%v", hasOPQ, tc.wantPQ)
			}

			msg := []byte("HELLO-REALITY")
			if _, err := cliConn.Write(msg); err != nil {
				_ = cliConn.Close()
				t.Fatalf("cliConn.Write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(cliConn, got); err != nil || !bytes.Equal(got, msg) {
				_ = cliConn.Close()
				t.Fatalf("echo mismatch: err=%v got=%q", err, got)
			}

			srvEKM := <-srvEKMCh
			srvPQ := <-srvPQCh
			if !bytes.Equal(cliEKM, srvEKM) {
				_ = cliConn.Close()
				t.Fatalf("EKM mismatch through WrapNoCloseNotify: cli=%x srv=%x", cliEKM, srvEKM)
			}
			if srvPQ != tc.wantPQ {
				_ = cliConn.Close()
				t.Fatalf("server IsOuterPQConn = %v, want %v", srvPQ, tc.wantPQ)
			}

			// Now close the client connection and prove ZERO bytes / ZERO alert records leave the wire!
			rec.closing.Store(true)
			_ = cliConn.Close()
			_ = cliConn.Close()
			<-srvDone

			postBytes, postWrites := rec.PostCloseBytes()
			if len(postBytes) != 0 || postWrites != 0 || countTLSAlertRecords(postBytes) != 0 {
				t.Fatalf("P0-2b VIOLATION: reality client wrote %d bytes (%d writes, %x) on Close()",
					len(postBytes), postWrites, postBytes)
			}
		})
	}
}
