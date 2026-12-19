package helix_crypto

import (
	"crypto/rand"
	"net"
	"testing"
)

func BenchmarkHandshakeHLX9(b *testing.B) {
	const psk = "bench-hlx9-psk"
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	spub, err := DeriveServerStaticPub(psk, seed)
	if err != nil {
		b.Fatal(err)
	}
	ekm := make([]byte, 32)
	_, _ = rand.Read(ekm)
	outerFalse := false

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, s := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			st, serr := ServerHandshake(s, psk, nil, Options{
				ServerStaticSeed:         seed,
				RequireExplicitServerKey: true,
				ChannelBinding:           ekm,
				OuterPQ:                  &outerFalse,
				DisableSPQR:              true,
			})
			if st != nil {
				_ = st.Close()
			}
			_ = s.Close()
			errCh <- serr
		}()
		cs, cerr := ClientHandshake(c, psk, Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
			ChannelBinding:           ekm,
			OuterPQ:                  &outerFalse,
			DisableSPQR:              true,
		})
		if cs != nil {
			_ = cs.Close()
		}
		_ = c.Close()
		if cerr != nil {
			b.Fatalf("client HLX9: %v", cerr)
		}
		if serr := <-errCh; serr != nil {
			b.Fatalf("server HLX9: %v", serr)
		}
	}
}

func BenchmarkHandshakeHLC9Compact(b *testing.B) {
	const psk = "bench-hlc9-psk"
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	spub, err := DeriveServerStaticPub(psk, seed)
	if err != nil {
		b.Fatal(err)
	}
	ekm := make([]byte, 32)
	_, _ = rand.Read(ekm)
	outerTrue := true

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, s := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			st, serr := ServerHandshake(s, psk, nil, Options{
				ServerStaticSeed:         seed,
				RequireExplicitServerKey: true,
				ChannelBinding:           ekm,
				OuterPQ:                  &outerTrue,
				DisableSPQR:              true,
			})
			if st != nil {
				_ = st.Close()
			}
			_ = s.Close()
			errCh <- serr
		}()
		cs, cerr := ClientHandshake(c, psk, Options{
			ServerStaticPub:          spub,
			RequireExplicitServerKey: true,
			ChannelBinding:           ekm,
			OuterPQ:                  &outerTrue,
			DisableSPQR:              true,
		})
		if cs != nil {
			_ = cs.Close()
		}
		_ = c.Close()
		if cerr != nil {
			b.Fatalf("client HLC9: %v", cerr)
		}
		if serr := <-errCh; serr != nil {
			b.Fatalf("server HLC9: %v", serr)
		}
	}
}
