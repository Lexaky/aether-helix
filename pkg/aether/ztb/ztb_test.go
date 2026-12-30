package ztb

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/anytls_tcp"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
	"proto-lab/pkg/common"
)

func TestZeroTrustDomesticBridgeEndToEndPQAndDecorrelation(t *testing.T) {
	const (
		bridgePSK   = "ru-bridge-hop1-transport-token"
		upstreamPSK = "nl-exit-hop2-transport-token"
		e2ePQPSK    = "client-to-nl-secret-never-on-bridge!!"
		secretMsg   = "TOP-SECRET-INSTAGRAM-PAYLOAD-ZERO-TRUST-VERIFIED-2026"
	)

	// 1. Mock "whitelisted domestic donor" TLS 1.3 site (e.g., vk.com / yandex.ru)
	donorCert, _ := common.GenerateSelfSignedCert("whitelisted-ru-donor.ru")
	donorLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{donorCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("donor listen: %v", err)
	}
	defer donorLn.Close()
	donorSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("DOMESTIC-WHITELIST-SITE"))
	})}
	go func() { _ = donorSrv.Serve(donorLn) }()
	defer donorSrv.Close()

	// 2. Foreign Exit Server (NL VPS) holding e2ePQPSK + Conflux ServerRegistry
	exitReg := conflux.NewServerRegistry(e2ePQPSK, helix_crypto.Options{}, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	exitCert, _ := common.GenerateSelfSignedCert("nl-exit.example")
	exitAny := anytls_tcp.NewServer(upstreamPSK, func(st io.ReadWriteCloser) {
		_ = exitReg.HandleCarrierLeg(st, "anytls")
	})
	exitMux := http.NewServeMux()
	exitMux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		exitAny.HandleHTTP(w, r, nil)
	})
	exitHTTP := &http.Server{Handler: exitMux}
	_ = http2.ConfigureServer(exitHTTP, &http2.Server{})
	exitRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("exit listen: %v", err)
	}
	exitRL := reality.NewListenerWithOptions(exitRawLn, exitCert, upstreamPSK, donorLn.Addr().String(), nil, reality.ListenerOptions{
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
	})
	defer exitRL.Close()
	go func() { _ = exitHTTP.Serve(exitRL) }()
	defer exitHTTP.Close()

	// 3. Untrusted Domestic Bridge (RU Cloud VM) -> has ZERO knowledge of e2ePQPSK!
	var spyMu sync.Mutex
	var bridgeSawPlaintext bool
	bridge, err := Start(Config{
		ListenAddr:      "127.0.0.1:0",
		BridgeSNI:       "whitelisted-ru-donor.ru",
		BridgeDonor:     donorLn.Addr().String(),
		BridgePSK:       bridgePSK,
		UpstreamAddr:    exitRawLn.Addr().String(),
		UpstreamSNI:     "nl-exit.example",
		UpstreamPSK:     upstreamPSK,
		UpstreamCertPin:          exitRL.CertPinSHA256(),
		MaxJitterMs:              4,
		SkipInitialProbe:         true,
		AllowPrivateDonorForTest: true,
		OnInspectWire: func(b []byte) {
			if bytes.Contains(b, []byte(secretMsg)) || bytes.Contains(b, []byte("instagram.com")) {
				spyMu.Lock()
				bridgeSawPlaintext = true
				spyMu.Unlock()
			}
		},
	})
	if err != nil {
		t.Fatalf("ztb.Start: %v", err)
	}
	defer bridge.Close()

	// 4. Verify unauthenticated active probe to RU Bridge receives the REAL domestic donor certificate!
	probe, err := tls.Dial("tcp", bridge.Addr().String(), &tls.Config{
		ServerName:         "whitelisted-ru-donor.ru",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("probe bridge: %v", err)
	}
	gotCN := probe.ConnectionState().PeerCertificates[0].Subject.CommonName
	_ = probe.Close()
	if gotCN != "whitelisted-ru-donor.ru" {
		t.Fatalf("active probe saw CN=%q, want whitelisted-ru-donor.ru", gotCN)
	}

	// 5. Client connects ONLY to RU Bridge using bridgePSK for Hop-1, and runs E2E PQ Helix (e2ePQPSK) to NL Exit!
	pool := anytls_tcp.NewClientPool(bridge.Addr().String(), "whitelisted-ru-donor.ru", bridgePSK)
	defer pool.Close()
	sess, err := conflux.NewClientSessionWithConfig(e2ePQPSK, helix_crypto.Options{}, conflux.SessionConfig{
		TargetLegs:     2,
		EnableMaybenot: true,
	}, func() (io.ReadWriteCloser, string, error) {
		st, err := pool.OpenStream(context.Background())
		return st, "ztb-anytls", err
	})
	if err != nil {
		t.Fatalf("NewClientSession via ZTB: %v", err)
	}
	defer sess.Close()

	st, err := sess.OpenStreamWithTarget("www.instagram.com:443")
	if err != nil {
		t.Fatalf("OpenStreamWithTarget: %v", err)
	}
	defer st.Close()

	payload := bytes.Repeat([]byte(secretMsg), 200) // ~10.6 KB containing repeated target plaintext
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull via ZTB: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("payload mismatch across 3-hop ZTB!")
	}
	spyMu.Lock()
	leaked := bridgeSawPlaintext
	spyMu.Unlock()
	if leaked {
		t.Fatal("ZERO-TRUST VIOLATION: domestic bridge observed plaintext secret or target domain!")
	}
	if bridge.RechunkedWrites.Load() < 4 {
		t.Fatalf("expected MUFFLER rechunked writes >=4, got %d", bridge.RechunkedWrites.Load())
	}
	t.Logf("PASS Helix-ZTB: 3-hop E2E PQ ObfuKEM+MultiPath succeeded! Bridge saw 0 plaintext, bridged=%dB across %d decorrelated writes, unauth probe got domestic cert (%s)!",
		bridge.BytesBridged.Load(), bridge.RechunkedWrites.Load(), gotCN)
}
