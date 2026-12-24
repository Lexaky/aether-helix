package udpsidecar

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/helix_crypto"
)

// TestV811BindSessionPreservesLiveUDPOnMasterRotation proves Root Cause #6 fix:
// When Conflux rotates SessionMaster on a secondary 1-RTT leg (PQRefreshEvery=5) and
// server.go calls udpSidecarSrv.BindSession(sess, newMaster), an already-active UDP
// client keeps passing probes/datagrams with zero blackhole!
func TestV811BindSessionPreservesLiveUDPOnMasterRotation(t *testing.T) {
	const psk = "v811-udp-rotation-test-psk"
	seed := bytes.Repeat([]byte{0x77}, 32)
	pub, err := helix_crypto.DeriveServerStaticPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	srvUDP, err := StartServer("127.0.0.1:0", pub, psk, nil)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srvUDP.Close()

	srvOpts := helix_crypto.Options{ServerStaticSeed: seed, DisableSPQR: true, DisableCellQuantize: true}
	cliOpts := helix_crypto.Options{ServerStaticPub: pub, RequireExplicitServerKey: true, DisableSPQR: true, DisableCellQuantize: true}
	reg := conflux.NewServerRegistry(psk, srvOpts, func(st io.ReadWriteCloser) { _ = st.Close() })
	defer reg.Close()

	boundSrvCh := make(chan *conflux.Session, 1)
	reg.SetSessionLifecycleHooks(func(sess *conflux.Session, master [32]byte) {
		select {
		case boundSrvCh <- sess:
		default:
		}
		_ = srvUDP.BindSession(sess, master)
	}, func(sid [16]byte) {
		srvUDP.UnbindSession(sid)
	})

	cfg := conflux.DefaultMultiPathConfig()
	cfg.TargetLegs = 1
	cfg.MaxLegs = 1
	cfg.XMUX = conflux.XMUXConfig{Enabled: false}
	cliSess, err := conflux.NewClientSessionWithConfig(psk, cliOpts, cfg, func() (io.ReadWriteCloser, string, error) {
		c, s := net.Pipe()
		go func() { _ = reg.HandleCarrierLeg(s, "direct") }()
		return c, "direct", nil
	})
	if err != nil {
		t.Fatalf("NewClientSessionWithConfig: %v", err)
	}
	defer cliSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	uc, err := AttachClient(ctx, srvUDP.Addr().String(), cliSess, ClientOptions{
		ServerStaticPub: pub,
		FallbackKey:     psk,
		EnableFEC:       true,
	})
	if err != nil || !uc.Healthy() {
		t.Fatalf("AttachClient failed or unhealthy: err=%v healthy=%v", err, uc != nil && uc.Healthy())
	}
	defer uc.Close()

	// Simulate Leg #5 HLX9 PQRefreshEvery rotating SessionMaster on server!
	var newMaster [32]byte
	for i := range newMaster {
		newMaster[i] = byte(0xC0 + i)
	}
	var boundSrvSess *conflux.Session
	select {
	case boundSrvSess = <-boundSrvCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server session bind")
	}
	if boundSrvSess == nil {
		t.Fatal("expected server session bound")
	}
	if err := srvUDP.BindSession(boundSrvSess, newMaster); err != nil {
		t.Fatalf("re-BindSession: %v", err)
	}

	// Active UDP client MUST continue passing live probes immediately!
	pCtx, pCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer pCancel()
	if _, err := uc.Probe(pCtx); err != nil {
		t.Fatalf("REGRESSION: BindSession rotation blackholed active UDP sidecar client: %v", err)
	}
}
