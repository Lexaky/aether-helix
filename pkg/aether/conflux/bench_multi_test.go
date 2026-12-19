package conflux

import (
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"

	"proto-lab/pkg/aether/helix_crypto"
)

func BenchmarkConflux16StreamsTCP(b *testing.B) {
	const psk = "bench-conflux-16streams-psk"
	const numStreams = 16
	const chunkSize = 1400
	const chunksPerStream = 64

	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	spub, err := helix_crypto.DeriveServerStaticPub(psk, seed)
	if err != nil {
		b.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	srvOpts := helix_crypto.Options{
		ServerStaticSeed:         seed,
		RequireExplicitServerKey: true,
		StealthProfile:           "balanced",
	}
	cliOpts := helix_crypto.Options{
		ServerStaticPub:          spub,
		RequireExplicitServerKey: true,
		StealthProfile:           "balanced",
	}
	cfg := DefaultMultiPathConfig()
	cfg.StealthProfile = "balanced"
	cfg.TargetLegs = 1
	cfg.MaxLegs = 2

	reg := NewServerRegistryWithConfig(psk, srvOpts, cfg, func(st io.ReadWriteCloser) {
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

	sess, err := NewClientSessionWithConfig(psk, cliOpts, cfg, func() (io.ReadWriteCloser, string, error) {
		c, derr := net.Dial("tcp", ln.Addr().String())
		if derr != nil {
			return nil, "", derr
		}
		return c, "direct", nil
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()

	payload := make([]byte, chunkSize)
	_, _ = rand.Read(payload)

	b.SetBytes(int64(numStreams * chunksPerStream * chunkSize))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		var wg sync.WaitGroup
		wg.Add(numStreams)
		for s := 0; s < numStreams; s++ {
			go func() {
				defer wg.Done()
				st, oerr := sess.OpenStream()
				if oerr != nil {
					return
				}
				for c := 0; c < chunksPerStream; c++ {
					if _, werr := st.Write(payload); werr != nil {
						break
					}
				}
				_ = st.Close()
			}()
		}
		wg.Wait()
	}
}
