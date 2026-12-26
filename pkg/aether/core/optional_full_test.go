//go:build full_carriers

package core

import (
	"bytes"
	"io"
	"testing"

	"proto-lab/pkg/aether/anytls_tcp"
)

func TestAnyTLSV2ServerPushedPaddingSchemeEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startLocalEchoServer(t)
	defer stopEcho()

	srvPort := getFreePort(t)
	const psk = "anytls-v2-padding-test-psk"
	customScheme := "stop=4\n0=120-260\n1=400-800,c,200-400\n2=100-300\n3=50-150"
	wantParsed, err := anytls_tcp.ParsePaddingScheme(customScheme)
	if err != nil {
		t.Fatalf("ParsePaddingScheme: %v", err)
	}

	srv, err := StartServer(ServerConfig{
		TCPPort:             srvPort,
		PSK:                 psk,
		SNI:                 "localhost",
		RealityDonor:        "127.0.0.1:1",
		AnyTLSPaddingScheme: customScheme,
		AllowPrivateForTest: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	eng := NewClientEngine()
	cfg := DefaultConfig("127.0.0.1", psk)
	cfg.TCPPort = srvPort
	cfg.SNI = "localhost"
	cfg.ServerStaticPub = srv.ServerStaticPubB64()
	cfg.ServerCertPin = srv.CertPinB64()
	cfg.Carrier = CarrierAnyTLS // Explicitly configured AnyTLS v2
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	st, err := eng.DialTarget(echoAddr)
	if err != nil {
		t.Fatalf("DialTarget(AnyTLS v2): %v", err)
	}
	payload := []byte("ANYTLS-V2-SERVER-PUSHED-PADDING-TEST")
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()
	if !bytes.Equal(payload, got) {
		t.Fatalf("AnyTLS v2 echo mismatch")
	}

	if gotMD5 := eng.ActiveAnyTLSPaddingMD5(); gotMD5 != wantParsed.MD5Hex() {
		t.Fatalf("AnyTLS v2 PaddingScheme push mismatch: got md5=%q want=%q", gotMD5, wantParsed.MD5Hex())
	}
}
