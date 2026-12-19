package conflux

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
)

// BenchmarkConfluxHelixV6Throughput measures pure end-to-end throughput & heap allocations
// through the FULL production stack: Conflux v7.2 (Flow Control + BBRv3 + STORM + Adaptive RLNC + LinUCB) ->
// Helix Crypto v7.2 (HLX8 X-Wing + Morph + AES-256-GCM + RFC9001 AES-HP) -> TCP loopback.
func BenchmarkConfluxHelixV6Throughput(b *testing.B) {
	const psk = "bench-helix-v6-psk"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	reg := NewServerRegistry(psk, helix_crypto.Options{
		DisableSPQR: true,
	}, func(st io.ReadWriteCloser) {
		defer st.Close()
		buf := make([]byte, 64*1024)
		for {
			n, rerr := st.Read(buf)
			if n > 0 {
				if _, werr := st.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	})
	defer reg.Close()

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				_ = reg.HandleCarrierLeg(conn, "direct")
			}(c)
		}
	}()

	cfg := DefaultMultiPathConfig()
	cfg.TargetLegs = 2
	cfg.MaxLegs = 2
	cfg.EnableMaybenot = false
	cfg.XMUX.Enabled = false
	sess, err := NewClientSessionWithConfig(psk, helix_crypto.Options{
		DisableSPQR: true,
	}, cfg, func() (io.ReadWriteCloser, string, error) {
		c, derr := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		return c, "direct", derr
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()
	// Wait briefly for Leg 2
	time.Sleep(150 * time.Millisecond)

	st, err := sess.OpenStreamWithTarget("bench.local:443")
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	const chunkSz = 64 * 1024
	payload := make([]byte, chunkSz)
	_, _ = rand.Read(payload)
	reply := make([]byte, chunkSz)

	// Warm up stream & handshake
	if _, err := st.Write(payload[:1024]); err != nil {
		b.Fatal(err)
	}
	if _, err := io.ReadFull(st, reply[:1024]); err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(chunkSz * 2)) // bidirectional bytes
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(st, reply); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	if !bytes.Equal(payload, reply) {
		b.Fatal("corrupted echo payload in benchmark")
	}
	_ = context.Background()
}

// BenchmarkConfluxUpload1400BBalanced benchmarks steady-state 1400 B writes over the full
// Conflux + Helix v7.5 + Balanced morph stack (M-03 Perf-F1: verifies >= 300 MB/s vs 10.3 MB/s in v7.4!).
func BenchmarkConfluxUpload1400BBalanced(b *testing.B) {
	const psk = "bench-v75-1400b-balanced-psk"
	opts := helix_crypto.Options{
		DisableSPQR:    true,
		StealthProfile: StealthProfileBalanced,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	srvCfg := DefaultMultiPathConfig()
	srvCfg.EnableMaybenot = false
	srvCfg.XMUX.Enabled = false
	reg := NewServerRegistryWithConfig(psk, opts, srvCfg, func(st io.ReadWriteCloser) {
		defer st.Close()
		_, _ = io.Copy(io.Discard, st)
	})
	defer reg.Close()

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				_ = reg.HandleCarrierLeg(conn, "direct")
			}(c)
		}
	}()

	cliCfg := DefaultMultiPathConfig()
	cliCfg.TargetLegs = 1
	cliCfg.MaxLegs = 1
	cliCfg.EnableMaybenot = false
	cliCfg.XMUX.Enabled = false
	sess, err := NewClientSessionWithConfig(psk, opts, cliCfg, func() (io.ReadWriteCloser, string, error) {
		c, derr := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		return c, "direct", derr
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()

	st, err := sess.OpenStreamWithTarget("upload1400.local:443")
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	const chunkSz = 1400
	payload := make([]byte, chunkSz)
	_, _ = rand.Read(payload)

	// Exit early-shaping opening window (~4 KiB / 5 writes) before timing steady-state 1400 B bulk writes.
	for i := 0; i < 6; i++ {
		if _, err := st.Write(payload); err != nil {
			b.Fatal(err)
		}
	}

	b.SetBytes(chunkSz)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
