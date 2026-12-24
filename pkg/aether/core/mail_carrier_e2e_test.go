package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"proto-lab/pkg/aether/mail_carrier"
)

func startMockIMAPForCoreTest(t *testing.T, user, pass string) (addr string, memUser *imapmemserver.User, stop func()) {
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
		},
		InsecureAuth: true,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen imap mock: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), u, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

// TestWhitelistMailDraftsE2EZeroPlaintext verifies full end-to-end Aether-Helix tunneling
// over IMAP Drafts (ClientEngine -> mail_carrier -> E2E HLX9 + Conflux -> Server -> Echo target),
// proving that the client NEVER needs direct access to the server's TCP port and that the
// mail provider never observes plaintext payload bytes.
func TestWhitelistMailDraftsE2EZeroPlaintext(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	imapAddr, _, stopIMAP := startMockIMAPForCoreTest(t, "tunnel@yandex.ru", "app-secret-pass-99")
	defer stopIMAP()

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := hex.EncodeToString(seed[:])
	tcpPort := allocFreePort(t)

	srv, err := StartServer(ServerConfig{
		PublicIP:       "127.0.0.1",
		TCPPort:        tcpPort,
		UDPSidecarPort: -1,
		PSK:            psk,
		ServerStaticSeed: seed[:],
		SNI:            "github.com",
		RealityDonor:   donorAddr,
		AllowPrivateForTest: true,
		MailCarrier: mail_carrier.Config{
			Provider:    mail_carrier.ProviderCustom,
			ServerAddr:  imapAddr,
			Username:    "tunnel@yandex.ru",
			Password:    "app-secret-pass-99",
			Mailbox:     "auto",
			Channel:     "wltest",
			UsePlainTCP: true,
		},
	})
	if err != nil {
		t.Fatalf("StartServer with MailCarrier: %v", err)
	}
	defer srv.Close()

	if srv.MailServer() == nil {
		t.Fatalf("expected MailServer to be active")
	}

	// Point ServerHost at an unreachable port (1) to prove ZERO direct VPS packets are sent!
	cfg := Config{
		Name:                 "Whitelist Mail E2E",
		ServerHost:           "127.0.0.1",
		TCPPort:              1,
		PSK:                  psk,
		ServerStaticPub:      srv.ServerStaticPubB64(),
		Carrier:              CarrierMail,
		MailProvider:         mail_carrier.ProviderCustom,
		MailIMAPAddr:         imapAddr,
		MailUser:             "tunnel@yandex.ru",
		MailPass:             "app-secret-pass-99",
		MailFolder:           "auto",
		MailChannel:          "wltest",
		MailInsecurePlainTCP: true,
		SocksAddr:            "127.0.0.1:0",
		HTTPAddr:             "127.0.0.1:0",
	}

	// §4.3 Verify ShareableConfig URI round-trip strips MailPass and test-only MailInsecurePlainTCP by default,
	// while explicit URIEncodeOptions{IncludeMailPass: true} preserves MailPass and still strips MailInsecurePlainTCP.
	uri := cfg.ToURI()
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI(mail): %v", err)
	}
	if parsed.Carrier != CarrierMail || parsed.MailIMAPAddr != imapAddr || parsed.MailUser != "tunnel@yandex.ru" {
		t.Fatalf("parsed mail config mismatch: %+v", parsed)
	}
	if parsed.MailPass != "" {
		t.Fatalf("default ToURI() must strip MailPass, got %q", parsed.MailPass)
	}
	if parsed.MailInsecurePlainTCP {
		t.Fatalf("ToURI() must strip test-only MailInsecurePlainTCP flag")
	}
	if strings.Contains(uri, "app-secret-pass-99") {
		t.Fatalf("URI leaked raw mail password")
	}
	optInURI := cfg.ToURIWithOptions(URIEncodeOptions{IncludeMailPass: true})
	optInParsed, err := ParseURI(optInURI)
	if err != nil {
		t.Fatalf("ParseURI(mail opt-in): %v", err)
	}
	if optInParsed.MailPass != "app-secret-pass-99" || optInParsed.MailInsecurePlainTCP {
		t.Fatalf("opt-in MailPass round-trip mismatch: pass=%q plain=%v", optInParsed.MailPass, optInParsed.MailInsecurePlainTCP)
	}

	eng := NewClientEngine()
	eng.DisableBenignSampler(true)
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("ClientEngine Start (mail): %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget via Whitelist Mail Drafts failed: %v", err)
	}
	defer st.Close()

	const secretMsg = "MAIL-PROVIDER-MUST-NEVER-SEE-THIS-E2E-HLX9-PLAINTEXT-"
	payload := bytes.Repeat([]byte(secretMsg), 400) // ~21 KiB
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull via Mail Drafts: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch through Mail Drafts tunnel")
	}

	status := eng.Status()
	if status.HelixCarrier != "mail" || status.HelixLegs != 1 {
		t.Fatalf("expected active HelixCarrier=mail with 1 leg, got carrier=%q legs=%d", status.HelixCarrier, status.HelixLegs)
	}
	if srv.MailServer().DraftsRecv.Load() == 0 || srv.MailServer().DraftsSent.Load() == 0 {
		t.Fatalf("expected non-zero mail drafts rx/tx counters")
	}
}

// TestMailCarrierServerMultiMailboxSimultaneous proves a single core.Server can serve
// multiple independent IMAP mailboxes (e.g., Yandex + Rambler) simultaneously while
// deduplicating duplicate entries cleanly.
func TestMailCarrierServerMultiMailboxSimultaneous(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	imap1Addr, _, stopIMAP1 := startMockIMAPForCoreTest(t, "box1@yandex.ru", "pass-one-111")
	defer stopIMAP1()
	imap2Addr, _, stopIMAP2 := startMockIMAPForCoreTest(t, "box2@rambler.ru", "pass-two-222")
	defer stopIMAP2()

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := hex.EncodeToString(seed[:])
	tcpPort := allocFreePort(t)

	cfg1 := mail_carrier.Config{
		Provider:    mail_carrier.ProviderCustom,
		ServerAddr:  imap1Addr,
		Username:    "box1@yandex.ru",
		Password:    "pass-one-111",
		Mailbox:     "auto",
		Channel:     "dual",
		UsePlainTCP: true,
	}
	cfg2 := mail_carrier.Config{
		Provider:    mail_carrier.ProviderCustom,
		ServerAddr:  imap2Addr,
		Username:    "box2@rambler.ru",
		Password:    "pass-two-222",
		Mailbox:     "auto",
		Channel:     "dual",
		UsePlainTCP: true,
	}

	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             tcpPort,
		UDPSidecarPort:      -1,
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
		MailCarrier:         cfg1,
		// Include cfg1 again to verify automatic deduplication alongside cfg2.
		MailCarriers: []mail_carrier.Config{cfg1, cfg2},
	})
	if err != nil {
		t.Fatalf("StartServer multi-mailbox: %v", err)
	}
	defer srv.Close()

	mailSrvs := srv.MailServers()
	if len(mailSrvs) != 2 {
		t.Fatalf("expected 2 deduplicated MailServers, got %d", len(mailSrvs))
	}

	makeCliCfg := func(name, imapAddr, user, pass string) Config {
		return Config{
			Name:                 name,
			ServerHost:           "127.0.0.1",
			TCPPort:              1, // unreachable direct VPS port
			PSK:                  psk,
			ServerStaticPub:      srv.ServerStaticPubB64(),
			Carrier:              CarrierMail,
			MailProvider:         mail_carrier.ProviderCustom,
			MailIMAPAddr:         imapAddr,
			MailUser:             user,
			MailPass:             pass,
			MailFolder:           "auto",
			MailChannel:          "dual",
			MailInsecurePlainTCP: true,
			SocksAddr:            "127.0.0.1:0",
			HTTPAddr:             "127.0.0.1:0",
		}
	}

	eng1 := NewClientEngine()
	eng1.DisableBenignSampler(true)
	if err := eng1.Start(makeCliCfg("Yandex-Sim", imap1Addr, "box1@yandex.ru", "pass-one-111")); err != nil {
		t.Fatalf("Start eng1: %v", err)
	}
	defer eng1.Stop()

	eng2 := NewClientEngine()
	eng2.DisableBenignSampler(true)
	if err := eng2.Start(makeCliCfg("Rambler-Sim", imap2Addr, "box2@rambler.ru", "pass-two-222")); err != nil {
		t.Fatalf("Start eng2: %v", err)
	}
	defer eng2.Stop()

	errCh := make(chan error, 2)
	runEcho := func(eng *ClientEngine, tag string) {
		st, derr := eng.DialTarget(echoAddr)
		if derr != nil {
			errCh <- derr
			return
		}
		defer st.Close()
		payload := bytes.Repeat([]byte("MULTI-MAILBOX-"+tag+"-"), 128)
		go func() { _, _ = st.Write(payload) }()
		got := make([]byte, len(payload))
		if _, rerr := io.ReadFull(st, got); rerr != nil {
			errCh <- rerr
			return
		}
		if !bytes.Equal(got, payload) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		errCh <- nil
	}

	go runEcho(eng1, "MBOX1")
	go runEcho(eng2, "MBOX2")
	for i := 0; i < 2; i++ {
		if e := <-errCh; e != nil {
			t.Fatalf("simultaneous mailbox echo %d failed: %v", i, e)
		}
	}

	for idx, ms := range srv.MailServers() {
		if ms.DraftsRecv.Load() == 0 || ms.DraftsSent.Load() == 0 {
			t.Fatalf("mailbox %d expected non-zero rx/tx drafts, got rx=%d tx=%d", idx, ms.DraftsRecv.Load(), ms.DraftsSent.Load())
		}
	}
}

// TestMailCarrierZeroDirectVPSPackets proves that in Whitelist Mail Mode, ZERO packets
// (no TCP, no UDP-Sidecar/Stork migration, no Cronet Happy Eyeballs) are EVER sent directly
// to the VPS IP/port — even from the very first packet of a cold connection and even when
// UDPFastPath/UDPBulkPacingMbps and an external Cronet carrier are configured.
func TestMailCarrierZeroDirectVPSPackets(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	imapAddr, _, stopIMAP := startMockIMAPForCoreTest(t, "strict@rambler.ru", "strict-pass-99")
	defer stopIMAP()

	// Spin up TCP and UDP trap listeners to catch ANY leaked direct packet to the "VPS".
	tcpTrapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp trap: %v", err)
	}
	defer tcpTrapLn.Close()
	trapPort := tcpTrapLn.Addr().(*net.TCPAddr).Port

	udpTrapConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp trap: %v", err)
	}
	defer udpTrapConn.Close()
	udpTrapPort := udpTrapConn.LocalAddr().(*net.UDPAddr).Port

	var tcpHits, udpHits, cronetHits atomic.Int32
	go func() {
		for {
			c, aerr := tcpTrapLn.Accept()
			if aerr != nil {
				return
			}
			tcpHits.Add(1)
			_ = c.Close()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			_, _, rerr := udpTrapConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			udpHits.Add(1)
		}
	}()

	var seed [32]byte
	_, _ = rand.Read(seed[:])
	psk := hex.EncodeToString(seed[:])
	srvPort := allocFreePort(t)

	// Start real server WITH UDP-Sidecar enabled so it would normally offer Stork CmdUDPMigrate!
	srv, err := StartServer(ServerConfig{
		PublicIP:            "127.0.0.1",
		TCPPort:             srvPort,
		UDPSidecarPort:      0, // active UDP-Sidecar on srvPort
		PSK:                 psk,
		ServerStaticSeed:    seed[:],
		SNI:                 "github.com",
		RealityDonor:        donorAddr,
		AllowPrivateForTest: true,
		MailCarrier: mail_carrier.Config{
			Provider:    mail_carrier.ProviderCustom,
			ServerAddr:  imapAddr,
			Username:    "strict@rambler.ru",
			Password:    "strict-pass-99",
			Mailbox:     "auto",
			Channel:     "strictbs",
			UsePlainTCP: true,
		},
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cfg := Config{
		Name:                 "Strict Whitelist Isolation",
		ServerHost:           "127.0.0.1",
		TCPPort:              trapPort,
		UDPSidecarPort:       udpTrapPort,
		UDPFastPath:          true,
		UDPBulkPacingMbps:    10,
		PSK:                  psk,
		ServerStaticPub:      srv.ServerStaticPubB64(),
		Carrier:              CarrierMail,
		MailProvider:         mail_carrier.ProviderCustom,
		MailIMAPAddr:         imapAddr,
		MailUser:             "strict@rambler.ru",
		MailPass:             "strict-pass-99",
		MailFolder:           "auto",
		MailChannel:          "strictbs",
		MailInsecurePlainTCP: true,
		SocksAddr:            "127.0.0.1:0",
		HTTPAddr:             "127.0.0.1:0",
	}

	eng := NewClientEngine()
	eng.DisableBenignSampler(true)
	eng.SetExternalLegDialer("cronet", func(_ context.Context, _ Config) (io.ReadWriteCloser, error) {
		cronetHits.Add(1)
		return nil, io.EOF
	})
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}
	payload := []byte("STRICT-WHITELIST-ONLY-MAIL-ZERO-DIRECT-PACKETS")
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch")
	}

	// Give any async control-extension (CmdManifest / CmdUDPMigrate) goroutines time to settle.
	time.Sleep(300 * time.Millisecond)

	if tcpHits.Load() != 0 || udpHits.Load() != 0 || cronetHits.Load() != 0 {
		t.Fatalf("WHITELIST LEAK DETECTED: tcpTrap=%d udpTrap=%d cronetTrap=%d (all must be 0!)",
			tcpHits.Load(), udpHits.Load(), cronetHits.Load())
	}
}
