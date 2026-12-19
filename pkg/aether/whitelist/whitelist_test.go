package whitelist

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// verifyHelixV6OverConn runs a FULL E2E Aether-Helix v7 (HLX8 X-Wing: X25519 + Kemeleon ML-KEM-768 +
// O(1) CMT-4 CTX) bidirectional transfer over any whitelist prototype net.Conn!
func verifyHelixV6OverConn(t *testing.T, name string, cliConn, srvConn net.Conn, payloadBytes int) float64 {
	t.Helper()
	psk := "whitelist-e2e-test-psk-2026"
	srvOpts := helix_crypto.Options{
		DisableCellQuantize: true,
		DisableSPQR:         true,
	}
	cliOpts := helix_crypto.Options{
		DisableCellQuantize: true,
		DisableSPQR:         true,
	}

	payload := make([]byte, payloadBytes)
	_, _ = rand.Read(payload)

	srvErrCh := make(chan error, 1)
	go func() {
		ss, err := helix_crypto.ServerHandshake(srvConn, psk, nil, srvOpts)
		if err != nil {
			srvErrCh <- fmt.Errorf("server hs: %w", err)
			return
		}
		defer ss.Close()
		buf := make([]byte, payloadBytes)
		if _, err := io.ReadFull(ss, buf); err != nil {
			srvErrCh <- fmt.Errorf("server read: %w", err)
			return
		}
		if _, err := ss.Write(buf); err != nil {
			srvErrCh <- fmt.Errorf("server write: %w", err)
			return
		}
		srvErrCh <- nil
	}()

	start := time.Now()
	cs, err := helix_crypto.ClientHandshake(cliConn, psk, cliOpts)
	if err != nil {
		t.Fatalf("%s: client HLX7 handshake failed: %v", name, err)
	}
	defer cs.Close()
	if _, err := cs.Write(payload); err != nil {
		t.Fatalf("%s: client write failed: %v", name, err)
	}
	got := make([]byte, payloadBytes)
	if _, err := io.ReadFull(cs, got); err != nil {
		t.Fatalf("%s: client read echo failed: %v", name, err)
	}
	elapsed := time.Since(start)
	if err := <-srvErrCh; err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("%s: payload mismatch after HLX7 roundtrip!", name)
	}
	// Bidirectional bytes transferred = 2 * payloadBytes
	mbps := (float64(payloadBytes*2) * 8.0) / (elapsed.Seconds() * 1e6)
	t.Logf("[PASS] %-24s | HLX7 E2E %d KB x2 in %v -> %.2f Mbps", name, payloadBytes/1024, elapsed.Round(time.Millisecond), mbps)
	return mbps
}

// TestPrototype1_HelixTURN verifies RFC 5766/8656 pion/turn/v5 relay + DTLS 1.2 + SACK-ARQ + HLX7 E2E.
func TestPrototype1_HelixTURN(t *testing.T) {
	// Verify VK/Telemost ICE JSON parser
	iceJSON := `[{"urls":["stun:stun.vk.com:3478","turn:turn1.vk.com:3478?transport=udp"],"username":"u1","credential":"p1"}]`
	tAddr, tUser, tPass, err := ParseTURNFromICEJSON([]byte(iceJSON))
	if err != nil || tAddr != "turn1.vk.com:3478" || tUser != "u1" || tPass != "p1" {
		t.Fatalf("ParseTURNFromICEJSON failed: %q %q %q %v", tAddr, tUser, tPass, err)
	}

	turnSrv, err := StartEmbeddedTURNServer("127.0.0.1:0", "127.0.0.1", "vk.turn.test", "calluser", "callpass")
	if err != nil {
		t.Fatalf("embedded TURN start: %v", err)
	}
	defer turnSrv.Close()

	dtlsLn, err := ListenTURNRelay("127.0.0.1:0", "turn-psk-secret", 6)
	if err != nil {
		t.Fatalf("ListenTURNRelay: %v", err)
	}
	defer dtlsLn.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, err := dtlsLn.Accept()
		if err == nil {
			srvConnCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cliConn, err := DialTURNRelay(ctx, TURNRelayConfig{
		TURNServerAddr: turnSrv.Addr,
		Username:       "calluser",
		Password:       "callpass",
		Realm:          "vk.turn.test",
		PeerUDPAddr:    dtlsLn.Addr().String(),
		PSK:            "turn-psk-secret",
		ParityEvery:    6,
	})
	if err != nil {
		t.Fatalf("DialTURNRelay: %v", err)
	}
	defer cliConn.Close()

	srvConn := <-srvConnCh
	defer srvConn.Close()

	verifyHelixV6OverConn(t, "Proto1-Helix-TURN-DTLS", cliConn, srvConn, 128*1024)
}

// TestPrototype2_HelixSFU_DC_And_VP8RTP verifies BOTH WebRTC DataChannel AND VP8 RTP+FEC (with 5% drop!).
func TestPrototype2_HelixSFU_DC_And_VP8RTP(t *testing.T) {
	if presets := RussianVKSPresets(); len(presets) != 6 {
		t.Fatalf("expected 6 Russian VKS presets, got %d", len(presets))
	}

	// Subtest 2A: DataChannel (DC) mode + HLX7 E2E
	t.Run("SFU_DataChannel", func(t *testing.T) {
		sig := NewMemorySignaling()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		srvCh := make(chan net.Conn, 1)
		errCh := make(chan error, 1)
		go func() {
			c, err := AcceptSFUCreator(ctx, sig, SFUConfig{Mode: SFUModeDataChannel})
			if err != nil {
				errCh <- err
				return
			}
			srvCh <- c
		}()

		cliConn, err := DialSFUJoiner(ctx, sig, SFUConfig{Mode: SFUModeDataChannel})
		if err != nil {
			t.Fatalf("DialSFUJoiner DC: %v", err)
		}
		defer cliConn.Close()

		var srvConn net.Conn
		select {
		case srvConn = <-srvCh:
			defer srvConn.Close()
		case err := <-errCh:
			t.Fatalf("AcceptSFUCreator DC: %v", err)
		}

		verifyHelixV6OverConn(t, "Proto2A-Helix-SFU-DC", cliConn, srvConn, 256*1024)
	})

	// Subtest 2B: Pure VP8 Video RTP + GF(2^8) RLNC FEC under 5% simulated SFU RTP loss!
	t.Run("SFU_VP8_RTP_With5PctLoss", func(t *testing.T) {
		sig := NewMemorySignaling()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		srvCh := make(chan net.Conn, 1)
		errCh := make(chan error, 1)
		go func() {
			c, err := AcceptSFUCreator(ctx, sig, SFUConfig{
				Mode:        SFUModeVP8RTP,
				ParityEvery: 4,
				SimDropRate: 0.05, // 5% live RTP packet loss recovered by GF(2^8) RLNC + SACK-ARQ!
			})
			if err != nil {
				errCh <- err
				return
			}
			srvCh <- c
		}()

		cliConn, err := DialSFUJoiner(ctx, sig, SFUConfig{
			Mode:        SFUModeVP8RTP,
			ParityEvery: 4,
			SimDropRate: 0.05,
		})
		if err != nil {
			t.Fatalf("DialSFUJoiner VP8: %v", err)
		}
		defer cliConn.Close()

		var srvConn net.Conn
		select {
		case srvConn = <-srvCh:
			defer srvConn.Close()
		case err := <-errCh:
			t.Fatalf("AcceptSFUCreator VP8: %v", err)
		}

		verifyHelixV6OverConn(t, "Proto2B-SFU-VP8-5%Loss", cliConn, srvConn, 64*1024)
		rdCli := cliConn.(*ReliableDgramConn)
		rdSrv := srvConn.(*ReliableDgramConn)
		t.Logf("  VP8-RTP FEC stats: cliSent=%d cliFECRecov=%d srvFECRecov=%d retx=%d",
			rdCli.PktsSent.Load(), rdCli.PktsFECRecov.Load(), rdSrv.PktsFECRecov.Load(),
			rdCli.PktsRetransmit.Load()+rdSrv.PktsRetransmit.Load())
	})

	// Subtest 2C: Home-PC Wireline Zero-Trust Bridge (proves ZERO plaintext exposure on bridge!)
	t.Run("HomePC_ZeroTrust_Bridge", func(t *testing.T) {
		sig := NewMemorySignaling()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		nlClientSide, nlServerSide := net.Pipe()
		defer nlServerSide.Close()

		var sawSecret atomic.Bool
		secretCanary := []byte("SUPER-SECRET-USER-SNI-INSTAGRAM.COM")
		stats := &HomeBridgeStats{}

		go func() {
			mobileAtHome, err := AcceptSFUCreator(ctx, sig, SFUConfig{Mode: SFUModeDataChannel})
			if err != nil {
				return
			}
			_ = BridgeZeroTrust(ctx, mobileAtHome, HomeBridgeConfig{
				DialUpstream: func(context.Context) (net.Conn, error) { return nlClientSide, nil },
				MaxJitterMs:  2,
				OnInspectWire: func(raw []byte) {
					if bytes.Contains(raw, secretCanary) {
						sawSecret.Store(true)
					}
				},
			}, stats)
		}()

		phoneConn, err := DialSFUJoiner(ctx, sig, SFUConfig{Mode: SFUModeDataChannel})
		if err != nil {
			t.Fatalf("phone SFU join: %v", err)
		}
		defer phoneConn.Close()

		// Run full HLX8 E2E from Phone -> SFU -> HomePC (Zero-Trust!) -> NL VPS with secret canary inside!
		psk := "home-bridge-e2e-psk"
		done := make(chan error, 1)
		go func() {
			ss, err := helix_crypto.ServerHandshake(nlServerSide, psk, nil, helix_crypto.Options{
				DisableCellQuantize: true, DisableSPQR: true,
			})
			if err != nil {
				done <- err
				return
			}
			defer ss.Close()
			buf := make([]byte, len(secretCanary))
			if _, err := io.ReadFull(ss, buf); err != nil {
				done <- err
				return
			}
			_, err = ss.Write(buf)
			done <- err
		}()

		cs, err := helix_crypto.ClientHandshake(phoneConn, psk, helix_crypto.Options{
			DisableCellQuantize: true, DisableSPQR: true,
		})
		if err != nil {
			t.Fatalf("phone HLX7 hs: %v", err)
		}
		defer cs.Close()
		_, _ = cs.Write(secretCanary)
		echo := make([]byte, len(secretCanary))
		if _, err := io.ReadFull(cs, echo); err != nil {
			t.Fatalf("phone read echo: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("nl server err: %v", err)
		}
		if !bytes.Equal(echo, secretCanary) {
			t.Fatal("echo mismatch through HomePC bridge")
		}
		if sawSecret.Load() {
			t.Fatal("ZERO-TRUST VIOLATION: HomePC bridge observed plaintext canary!")
		}
		t.Logf("[PASS] Proto7-HomePC-ZTB     | bytes=%d rechunked=%d plaintextLeaked=false",
			stats.BytesInToUp.Load()+stats.BytesUpToIn.Load(), stats.RechunkedOps.Load())
	})
}

// TestPrototype3_HelixCensorLess verifies Budget Coalescing + Make-Before-Break Live Migration + HLX7 E2E!
func TestPrototype3_HelixCensorLess(t *testing.T) {
	srvConnCh := make(chan net.Conn, 1)
	clSrv := NewCensorLessServer("bridge-tok-2026", func(c net.Conn) {
		srvConnCh <- c
	})
	ts1 := httptest.NewServer(clSrv)
	defer ts1.Close()
	ts2 := httptest.NewServer(clSrv) // Second rotated FaaS URL sharing the backend registry!
	defer ts2.Close()

	ws1 := "ws" + strings.TrimPrefix(ts1.URL, "http") + "/ws"
	ws2 := "ws" + strings.TrimPrefix(ts2.URL, "http") + "/ws"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cliConn, err := DialCensorLess(ctx, CensorLessConfig{
		Endpoints:       []string{ws1, ws2},
		AuthToken:       "bridge-tok-2026",
		BatchMaxBytes:   64 * 1024,
		BatchFlushDelay: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("DialCensorLess: %v", err)
	}
	defer cliConn.Close()
	srvConn := <-srvConnCh
	defer srvConn.Close()

	// Trigger live make-before-break migration mid-session!
	if err := cliConn.LiveMigrate(ctx); err != nil {
		t.Fatalf("LiveMigrate failed: %v", err)
	}
	if cliConn.MigrationsDone.Load() != 1 {
		t.Fatalf("expected 1 live migration, got %d", cliConn.MigrationsDone.Load())
	}
	verifyHelixV6OverConn(t, "Proto3-CensorLess-WS", cliConn, srvConn, 256*1024)
	t.Logf("  CensorLess budget coalescing: %d KB -> %d WS msgs (migrations=%d)",
		cliConn.BytesCoalesced.Load()/1024, cliConn.MessagesSent.Load(), cliConn.MigrationsDone.Load())
}

// TestPrototype4_HelixSlipstreamDNS verifies Multipath DNS Striping + Single-Query 96B QNAME Codec + HLX8 E2E!
func TestPrototype4_HelixSlipstreamDNS(t *testing.T) {
	// 1. Verify AUD-10 retired McEliece PDK fails closed, and Single-Query 96B QNAME framing fits in ONE RFC 1035 QNAME!
	if _, err := helix_crypto.DeriveMcEliecePDKKey([]byte("dns-pdk")); !errors.Is(err, helix_crypto.ErrPDKDisabled) {
		t.Fatalf("expected ErrPDKDisabled for retired McEliece PDK, got %v", err)
	}
	ct := make([]byte, helix_crypto.McElieceCTSize)
	_, _ = rand.Read(ct)
	qname, err := EncodeSingleQueryMcElieceBootstrap(0xA1B2C3D4, ct, "t.helix.org")
	if err != nil {
		t.Fatalf("single-query 96B encode: %v", err)
	}
	if len(qname) > 253 {
		t.Fatalf("QNAME too long: %d", len(qname))
	}
	gotSID, gotCT, err := DecodeSingleQueryMcElieceBootstrap(qname, "t.helix.org")
	if err != nil || gotSID != 0xA1B2C3D4 || !bytes.Equal(gotCT, ct) {
		t.Fatalf("single-query 96B decode failed: err=%v sid=0x%x", err, gotSID)
	}
	t.Logf("[PASS] Slipstream 96B single-query QNAME=%d bytes (<=253B RFC 1035, McEliece PDK retired)", len(qname))

	// 2. Full Multipath Authoritative DNS Server + 2-Resolver Striping + HLX7 E2E
	srvConnCh := make(chan net.Conn, 1)
	dnsSrv, err := StartAuthoritativeDNSServer("127.0.0.1:0", "t.helix.org", func(c net.Conn) {
		srvConnCh <- c
	})
	if err != nil {
		t.Fatalf("StartAuthoritativeDNSServer: %v", err)
	}
	defer dnsSrv.Close()

	// Point 2 independent resolver slots at authoritative server to exercise multipath scheduler
	cliConn, err := DialSlipstreamDNS(SlipstreamConfig{
		BaseDomain: "t.helix.org",
		Resolvers: []DNSResolverEndpoint{
			{Addr: dnsSrv.Addr(), IsDoH: false},
			{Addr: dnsSrv.Addr(), IsDoH: false},
		},
		PollInterval: 5 * time.Millisecond,
		QueryTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialSlipstreamDNS: %v", err)
	}
	defer cliConn.Close()

	// Kick session creation via HLX7 handshake
	var srvConn net.Conn
	go func() {
		// Server accepts lazily on first DNS packet
	}()

	doneSrv := make(chan error, 1)
	go func() {
		srvConn = <-srvConnCh
		defer srvConn.Close()
		ss, err := helix_crypto.ServerHandshake(srvConn, "slipstream-psk", nil, helix_crypto.Options{
			DisableCellQuantize: true, DisableSPQR: true,
		})
		if err != nil {
			doneSrv <- err
			return
		}
		defer ss.Close()
		buf := make([]byte, 16*1024)
		if _, err := io.ReadFull(ss, buf); err != nil {
			doneSrv <- err
			return
		}
		_, err = ss.Write(buf)
		doneSrv <- err
	}()

	start := time.Now()
	cs, err := helix_crypto.ClientHandshake(cliConn, "slipstream-psk", helix_crypto.Options{
		DisableCellQuantize: true, DisableSPQR: true,
	})
	if err != nil {
		t.Fatalf("Slipstream HLX7 hs: %v", err)
	}
	defer cs.Close()
	pay := make([]byte, 16*1024)
	_, _ = rand.Read(pay)
	if _, err := cs.Write(pay); err != nil {
		t.Fatalf("Slipstream write: %v", err)
	}
	got := make([]byte, len(pay))
	if _, err := io.ReadFull(cs, got); err != nil {
		t.Fatalf("Slipstream read: %v", err)
	}
	if err := <-doneSrv; err != nil {
		t.Fatalf("Slipstream server: %v", err)
	}
	if !bytes.Equal(got, pay) {
		t.Fatal("Slipstream payload mismatch")
	}
	elapsed := time.Since(start)
	mbps := (float64(len(pay)*2) * 8.0) / (elapsed.Seconds() * 1e6)
	t.Logf("[PASS] Proto4-Slipstream-DNS | HLX7 E2E 16 KB x2 in %v -> %.2f Mbps (queries=%d multipath=%d)",
		elapsed.Round(time.Millisecond), mbps, cliConn.QueriesSent.Load(), cliConn.MultipathHits.Load())
}

// TestPrototype5_HelixDeadDrop_IMAP_And_Storage verifies BOTH IMAP Drafts+IDLE AND CloudStorage WebDAV/S3!
func TestPrototype5_HelixDeadDrop_IMAP_And_Storage(t *testing.T) {
	t.Run("IMAP_Drafts_IDLE", func(t *testing.T) {
		imapSrv, err := StartEmbeddedIMAPServer("127.0.0.1:0")
		if err != nil {
			t.Fatalf("StartEmbeddedIMAPServer: %v", err)
		}
		defer imapSrv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cli, err := DialIMAPDeadDrop(ctx, IMAPDeadDropConfig{
			ServerAddr: imapSrv.Addr(),
			Username:   "user@yandex.ru",
			Password:   "app-pass",
			Mailbox:    "Drafts",
			SessionTag: "sess1",
			PSK:        "imap-psk-2026",
			IsServer:   false,
			UseTLS:     false,
			PollBackup: 500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("DialIMAPDeadDrop cli: %v", err)
		}
		defer cli.Close()

		srv, err := DialIMAPDeadDrop(ctx, IMAPDeadDropConfig{
			ServerAddr: imapSrv.Addr(),
			Username:   "user@yandex.ru",
			Password:   "app-pass",
			Mailbox:    "Drafts",
			SessionTag: "sess1",
			PSK:        "imap-psk-2026",
			IsServer:   true,
			UseTLS:     false,
			PollBackup: 500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("DialIMAPDeadDrop srv: %v", err)
		}
		defer srv.Close()

		verifyHelixV6OverConn(t, "Proto5A-IMAP-DraftsIDLE", cli, srv, 64*1024)
	})

	t.Run("CloudStorage_WebDAV_S3", func(t *testing.T) {
		bucket := NewMemoryObjectBucket()
		ts := httptest.NewServer(bucket)
		defer ts.Close()

		cli, err := DialStorageDeadDrop(StorageDeadDropConfig{
			BaseURL:      ts.URL + "/helix-sync",
			SessionID:    "ydisk-1",
			PSK:          "ydisk-psk-2026",
			IsServer:     false,
			ChunkSize:    64 * 1024,
			MinPollDelay: 5 * time.Millisecond,
			MaxPollDelay: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("DialStorage cli: %v", err)
		}
		defer cli.Close()

		srv, err := DialStorageDeadDrop(StorageDeadDropConfig{
			BaseURL:      ts.URL + "/helix-sync",
			SessionID:    "ydisk-1",
			PSK:          "ydisk-psk-2026",
			IsServer:     true,
			ChunkSize:    64 * 1024,
			MinPollDelay: 5 * time.Millisecond,
			MaxPollDelay: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("DialStorage srv: %v", err)
		}
		defer srv.Close()

		verifyHelixV6OverConn(t, "Proto5B-Storage-WebDAV", cli, srv, 128*1024)
	})
}

// TestPrototype6_HelixCovertCast verifies 4-PAM 8x8 Luma Coding under +/-24 H.264 noise + frame drops + HLX7 E2E!
func TestPrototype6_HelixCovertCast(t *testing.T) {
	// 1. Direct codec stress test under aggressive +/-26 luma quantization noise!
	sample := make([]byte, 512)
	_, _ = rand.Read(sample)
	luma, err := EncodeBytesToLumaGrid(sample, 80, 45)
	if err != nil {
		t.Fatalf("EncodeBytesToLumaGrid: %v", err)
	}
	ApplyLossyNoise(luma, 26)
	dec, err := DecodeLumaGridToBytes(luma, 80, 45)
	if err != nil || !bytes.Equal(dec[:len(sample)], sample) {
		t.Fatal("CovertCast 4-PAM 8x8 luma codec failed under +/-26 noise!")
	}

	// 2. Full asymmetric CovertCast HLS Downlink (with +/-22 noise AND every 4th video frame dropped!) + tiny HTTP Uplink
	ccSrv := NewCovertCastServer(80, 45, 3, 22, 4)
	ts := httptest.NewServer(ccSrv)
	defer ts.Close()
	defer ccSrv.Close()

	upCli := &http.Client{Timeout: 5 * time.Second}
	ccCli := DialCovertCast(ts.URL, 80, 45, func(b []byte) error {
		resp, err := upCli.Post(ts.URL+"/uplink", "application/octet-stream", bytes.NewReader(b))
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		return nil
	})
	defer ccCli.Close()

	verifyHelixV6OverConn(t, "Proto6-CovertCast-Lossy", ccCli, ccSrv, 12*1024)
	t.Logf("  CovertCast lossy stats: decodedFrames=%d rlncRecoveredDroppedFrames=%d",
		ccCli.FramesDecoded.Load(), ccCli.FramesRecov.Load())
}

// TestPrototype7_CenPush_And_Orchestrator verifies Ed25519+AEAD push beacon security, replay rejection, and CUSUM failover!
func TestPrototype7_CenPush_And_Orchestrator(t *testing.T) {
	pub, priv := DeriveCenPushIdentity([]byte("cenpush-master-seed"))
	recvPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	psk := "cenpush-psk-2026"

	upd := RendezvousUpdate{
		Epoch:          1,
		IssuedUnix:     time.Now().Unix(),
		SFUPlatform:    "telemost",
		SFURoomURL:     "https://telemost.yandex.ru/j/99887766554433",
		CensorLessURLs: []string{"wss://d5d000000.apigw.yandexcloud.net/ws"},
		SlipstreamZone: "t.helix.org",
	}
	sealed, err := SealCenPushBeacon(upd, psk, priv, recvPriv.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("SealCenPushBeacon: %v", err)
	}
	if len(sealed) > CenPushMaxBytes {
		t.Fatalf("beacon too large for RuStore/VK Push: %d", len(sealed))
	}

	ver := NewCenPushVerifier(psk, pub, recvPriv)
	got, err := ver.OpenBeacon(sealed, time.Now())
	if err != nil || got.SFURoomURL != upd.SFURoomURL || got.Epoch != 1 {
		t.Fatalf("OpenBeacon failed: %v %+v", err, got)
	}
	// Replay must be rejected!
	if _, err := ver.OpenBeacon(sealed, time.Now()); err == nil {
		t.Fatal("CenPush failed to reject replayed beacon!")
	}
	// Forgery with wrong signing key (even with leaked PSK!) must be rejected!
	_, evilPriv := DeriveCenPushIdentity([]byte("attacker-seed"))
	upd.Epoch = 2
	forged, _ := SealCenPushBeacon(upd, psk, evilPriv, recvPriv.PublicKey().Bytes())
	if _, err := ver.OpenBeacon(forged, time.Now()); err == nil {
		t.Fatal("CenPush accepted beacon signed by wrong key with leaked PSK!")
	}
	t.Logf("[PASS] Proto7A-CenPush-Beacon| size=%dB (<=%dB), replay=BLOCKED, leaked-PSK forgery=BLOCKED", len(sealed), CenPushMaxBytes)

	// Orchestrator CUSUM failover test: Primary fails -> automatic failover to SFU -> CUSUM cools primary!
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	orch := NewWhitelistOrchestrator([]CarrierCandidate{
		{Name: "direct", Priority: 1, Dial: func(context.Context) (net.Conn, error) { return nil, errors.New("whitelist L3 drop") }},
		{Name: "sfu_vp8", Priority: 2, Dial: func(context.Context) (net.Conn, error) { return p1, nil }},
	})
	conn, picked, err := orch.DialBest(context.Background())
	if err != nil || picked != "sfu_vp8" || conn != p1 {
		t.Fatalf("Orchestrator failover failed: picked=%s err=%v", picked, err)
	}
	// Trigger CUSUM alarm on sfu_vp8 via repeated degradation reports
	alarmed := false
	for i := 0; i < 6; i++ {
		if orch.ReportDegradation("sfu_vp8", false) {
			alarmed = true
			break
		}
	}
	if !alarmed {
		t.Fatal("CUSUM detector failed to alarm on sustained degradation")
	}
	t.Logf("[PASS] Proto7B-Orchestrator  | auto-failover direct -> %s + N25 CUSUM alarm verified", picked)
}
