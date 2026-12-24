package core

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

func TestExplainConnectErrorPlainLanguage(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "tcp_connect_unreachable",
			err:  &reality.DialPhaseError{Phase: reality.DialPhaseTCPConnect, Err: errors.New("i/o timeout")},
			want: "Сервер недоступен",
		},
		{
			name: "clienthello_blocked_sni",
			err:  &reality.DialPhaseError{Phase: reality.DialPhaseClientHelloSent, Err: errors.New("i/o timeout")},
			want: "блокирует доменное имя",
		},
		{
			name: "clock_skew",
			err:  errors.New("helix v5 timestamp skew rejected (185s)"),
			want: "Неверное время",
		},
		{
			name: "access_revoked",
			err:  errors.New("user auth revoked by administrator"),
			want: "Доступ отозван",
		},
		{
			name: "strict_kill_switch",
			err:  errors.New("strict mode / kill switch: WFP StrictRoute failed"),
			want: "Kill Switch",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExplainConnectError(tc.err)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("ExplainConnectError(%v) = %q, want substring %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestSignedUpdateNoticeAndKeyRotationE2E(t *testing.T) {
	donorAddr, stopDonor := startLocalDummyDonor(t)
	defer stopDonor()
	echoAddr, stopEcho := startLocalEchoTarget(t)
	defer stopEcho()

	var oldSeed, newSeed [32]byte
	_, _ = rand.Read(oldSeed[:])
	_, _ = rand.Read(newSeed[:])
	oldPub, err := helix_crypto.DeriveServerStaticPubFromSeed(oldSeed[:])
	if err != nil {
		t.Fatalf("derive oldPub: %v", err)
	}
	newPub, err := helix_crypto.DeriveServerStaticPubFromSeed(newSeed[:])
	if err != nil {
		t.Fatalf("derive newPub: %v", err)
	}
	psk := "rot-test-psk-" + hex.EncodeToString(newSeed[:16])
	port := allocFreePort(t)

	// Start server rotated to newSeed while accepting oldSeed during grace period (§7.6)
	// AND advertising a signed update notice for v9.9.0 (§6.4)!
	srv, err := StartServer(ServerConfig{
		PublicIP:             "127.0.0.1",
		TCPPort:              port,
		UDPSidecarPort:       -1,
		PSK:                  psk,
		ServerStaticSeed:     newSeed[:],
		PrevServerStaticSeed: oldSeed[:],
		NextServerStaticPub:  newPub,
		NextKeyGraceUntil:    time.Now().Add(24 * time.Hour).Unix(),
		LatestClientVersion:  "9.9.0",
		ReleaseURL:           "https://github.com/Lexaky/aether-helix/releases/tag/v9.9.0",
		SNI:                  "rotate.example",
		RealityDonor:         donorAddr,
		AllowPrivateForTest:  true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	// 1. Client still holding the OLD URI (pinned to oldPub, zero URI reissue!) MUST connect cleanly!
	cfgOld := DefaultConfig("127.0.0.1", psk)
	cfgOld.TCPPort = port
	cfgOld.SNI = "rotate.example"
	cfgOld.ServerStaticPub = base64.RawURLEncoding.EncodeToString(oldPub)
	cfgOld.ServerCertPin = srv.CertPinB64()
	cfgOld.Carrier = CarrierHelix
	cfgOld.SocksAddr = "127.0.0.1:0"
	cfgOld.HTTPAddr = "127.0.0.1:0"

	engOld := NewClientEngine()
	engOld.DisableBenignSampler(true)
	if err := engOld.Start(cfgOld); err != nil {
		t.Fatalf("engOld.Start: %v", err)
	}
	defer engOld.Stop()
	verifyEchoStream(t, engOld, echoAddr, []byte("old-uri-key-rotation-grace-ok"))

	// 2. Client holding the NEW URI (pinned to newPub) connects simultaneously AND receives signed UpdateNotice!
	cfgNew := cfgOld
	cfgNew.ServerStaticPub = base64.RawURLEncoding.EncodeToString(newPub)
	engNew := NewClientEngine()
	engNew.DisableBenignSampler(true)
	if err := engNew.Start(cfgNew); err != nil {
		t.Fatalf("engNew.Start: %v", err)
	}
	defer engNew.Stop()
	verifyEchoStream(t, engNew, echoAddr, []byte("new-uri-key-rotation-ok"))

	// Wait briefly for in-band SignedServerStatement delivery over Conflux CmdManifest.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := engNew.Status()
		if strings.Contains(st.UpdateNotice, "v9.9.0") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	st := engNew.Status()
	if !strings.Contains(st.UpdateNotice, "v9.9.0") || !strings.Contains(st.UpdateNotice, "https://github.com/") {
		t.Fatalf("§6.4 expected signed UpdateNotice for v9.9.0, got %q", st.UpdateNotice)
	}
	if fm := engNew.getFailoverManager(); fm != nil {
		gotNext, grace := fm.ManifestNextStaticPub()
		if len(gotNext) != 32 || grace == 0 {
			t.Fatalf("§7.6 expected NextServerStaticPub learned from signed manifest, got len=%d grace=%d", len(gotNext), grace)
		}
	}

	// 3. Reject non-HTTPS ReleaseURL in manifest signing/verification (§6.4 safety).
	_, priv, _ := helix_crypto.DeriveManifestSigningKey(newSeed[:])
	if _, err := helix_crypto.SignServerManifest(priv, helix_crypto.ServerManifest{
		Epoch:           1,
		ServerStaticPub: newPub,
		LatestVersion:   "9.9.1",
		ReleaseURL:      "http://insecure.example/evil.exe",
	}); err == nil {
		t.Fatal("expected non-https ReleaseURL to be rejected")
	}
}
