//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"

	"proto-lab/pkg/aether/core"
)

type raceTestTun struct {
	closed chan struct{}
	once   sync.Once
}

func (f *raceTestTun) Read(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	case <-time.After(time.Millisecond):
		return 0, nil
	}
}
func (f *raceTestTun) Write(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	default:
		return len(p), nil
	}
}
func (f *raceTestTun) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *raceTestTun) Name() (string, error)              { return "tun0", nil }
func (f *raceTestTun) Start() error                       { return nil }
func (f *raceTestTun) UpdateRouteOptions(tun.Options) error { return nil }

func TestTrackedTunConcurrentReadWriteCloseNoWaitGroupRace(t *testing.T) {
	// CL-14: Stress-test concurrent Read/Write racing with Close()+Wait() to prove zero WaitGroup panic.
	for iter := 0; iter < 40; iter++ {
		raw := &raceTestTun{closed: make(chan struct{})}
		tt := &trackedTun{Tun: raw}
		var startWG sync.WaitGroup
		for g := 0; g < 8; g++ {
			startWG.Add(1)
			go func(id int) {
				defer startWG.Done()
				var buf [64]byte
				for i := 0; i < 20; i++ {
					if id%2 == 0 {
						_, _ = tt.Read(buf[:])
					} else {
						_, _ = tt.Write(buf[:])
					}
				}
			}(g)
		}
		time.Sleep(500 * time.Microsecond)
		_ = tt.Close()
		tt.Wait(200 * time.Millisecond)
		startWG.Wait()
	}
}

func TestTunManagerCL15TokenAndCharDeviceVerification(t *testing.T) {
	mgr := newTunManager(core.NewClientEngine())

	// Fail closed when token is not configured.
	if mgr.verifyTunControlToken([]byte("anything")) {
		t.Fatal("CL-15 regression: verifyTunControlToken accepted token when unset")
	}
	mgr.SetAPIToken("0123456789abcdef0123456789abcdef")
	if !mgr.verifyTunControlToken([]byte("0123456789abcdef0123456789abcdef")) {
		t.Fatal("expected exact session API token to verify")
	}
	if mgr.verifyTunControlToken([]byte("wrong-token")) || mgr.verifyTunControlToken([]byte{1}) {
		t.Fatal("CL-15 regression: wrong token accepted on tun socket")
	}

	// Regular file FD MUST be rejected by verifyTunCharDevice (not S_IFCHR).
	regPath := filepath.Join(t.TempDir(), "not-a-tun")
	f, err := os.Create(regPath)
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer f.Close()
	if err := verifyTunCharDevice(int(f.Fd())); err == nil {
		t.Fatal("CL-15 regression: verifyTunCharDevice accepted regular file FD")
	}
	// Character device (/dev/null) MUST pass S_IFCHR check.
	if devNull, err := os.Open(os.DevNull); err == nil {
		defer devNull.Close()
		if verr := verifyTunCharDevice(int(devNull.Fd())); verr != nil {
			t.Fatalf("expected /dev/null char device to pass S_IFCHR check: %v", verr)
		}
	}
}

func TestTunManagerCL10IPv6DisabledAndCL04UDPPorts(t *testing.T) {
	eng := core.NewClientEngine()
	defer eng.Stop()
	cfg := core.DefaultConfig("127.0.0.1", "deadbeefcafebabe0123456789abcdef0123456789abcdef")
	cfg.TCPPort = 1
	cfg.SocksAddr = "127.0.0.1:0"
	cfg.HTTPAddr = "127.0.0.1:0"
	cfg.SplitTunnel = true
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	mgr := newTunManager(eng)
	stackCtx, stackCancel := context.WithCancel(context.Background())
	mgr.stackCtx = stackCtx
	mgr.stackCancel = stackCancel
	defer mgr.StopTun()

	// Point dnsPool to a failing dialer so any query that reaches upstream fails — proves NODATA is local!
	mgr.dnsPool = newPersistentDNSTunnelContext(func(_ context.Context, _ string) (io.ReadWriteCloser, error) {
		return nil, io.EOF
	}, []string{"1.1.1.1:53"}, time.Second)
	mgr.SetIPv6Disabled(true)

	w := &recordingPacketWriter{}
	dst := M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:53"))
	for _, qtype := range []uint16{28, 64, 65} {
		q := buildTestDNSQuery(0x7000+qtype, "dualstack.example.com", qtype)
		mgr.handleDNSPacket(q, dst, w)
	}
	w.mu.Lock()
	pkts := append([][]byte(nil), w.packets...)
	w.mu.Unlock()
	if len(pkts) != 3 {
		t.Fatalf("CL-10 regression: expected 3 NODATA responses for AAAA/SVCB/HTTPS, got %d", len(pkts))
	}
	for i, p := range pkts {
		if len(p) < 12 || binary.BigEndian.Uint16(p[6:8]) != 0 {
			t.Fatalf("pkt[%d] expected 0 answers (NODATA), got %x", i, p)
		}
	}

	// CL-04: Blocked UDP ports (443, STUN 3478/19302) never bypass direct even for verified domestic RU IP.
	h := &aetherTunHandler{mgr: mgr}
	ruIP := netip.MustParseAddr("77.88.55.77")
	mgr.directIPs.MarkDirect([]netip.Addr{ruIP}, 60*time.Second, eng.SplitRouter())
	for _, p := range []uint16{443, 3478, 3479, 5349, 19302} {
		if h.isDirectUDPTarget(core.UDPAddrFromAddrPort(netip.AddrPortFrom(ruIP, p))) {
			t.Fatalf("CL-04 regression: UDP port %d bypassed tunnel for %s", p, ruIP)
		}
	}
}
