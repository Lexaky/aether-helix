package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// FuzzParseURI fuzzes ParseURI and LoadLocalConfigJSON across arbitrary URI/JSON payloads (P1 Fuzz Target).
// Enforces CO-01 / CL-03 security invariants on every successfully parsed output:
//   - Never panics.
//   - Shareable aether:// / aether-pool:// URIs ALWAYS reset SocksAddr/HTTPAddr to loopback defaults.
//   - Never permits test-only insecure transport flags.
//   - Never permits overbroad/catch-all DirectDomains rules.
func FuzzParseURI(f *testing.F) {
	f.Add(`aether://` + base64.RawURLEncoding.EncodeToString([]byte(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","socks_addr":"0.0.0.0:10808","http_addr":"[::]:10809"}`)))
	f.Add(`aether-pool://` + base64.RawURLEncoding.EncodeToString([]byte(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","direct_domains":["example.com","198.51.100.0/24"]}`)))
	f.Add(`aether://deadbeefcafebabe0123456789abcdef@203.0.113.5:443?sni=github.com&split=1&udp=1`)
	f.Add(`AETHER://deadbeefcafebabe0123456789abcdef@203.0.113.5:443?xhttp_insecure_test=1`)
	f.Add(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","socks_addr":"127.0.0.1:10808","http_addr":""}`)
	f.Add(`{"host":"203.0.113.5","psk":"deadbeefcafebabe0123456789abcdef","direct_domains":["0.0.0.0/0"]}`)
	f.Add("aether://psk@1.2.3.4:443\naether://psk2@5.6.7.8:443")
	f.Add("")
	f.Add("{")

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64<<10 {
			return
		}
		trimmed := strings.TrimSpace(input)
		lower := strings.ToLower(trimmed)
		isURI := strings.HasPrefix(lower, "aether://") || strings.HasPrefix(lower, "aether-pool://")

		if cfg, err := ParseURI(input); err == nil {
			if cfg.XHTTPInsecureSkipVerify || cfg.MailInsecurePlainTCP {
				t.Fatalf("ParseURI permitted test-only insecure flag")
			}
			for _, ep := range cfg.Endpoints {
				if ep.XHTTPInsecureSkipVerify {
					t.Fatalf("ParseURI permitted endpoint test-only insecure flag")
				}
			}
			if isURI {
				if cfg.SocksAddr != "127.0.0.1:10808" || cfg.HTTPAddr != "127.0.0.1:10809" {
					t.Fatalf("CO-01: URI import did not reset proxy bind addrs: socks=%q http=%q", cfg.SocksAddr, cfg.HTTPAddr)
				}
			} else {
				if cfg.SocksAddr != "" && !IsLoopbackListenAddr(cfg.SocksAddr) {
					t.Fatalf("CO-01: JSON import allowed non-loopback socks_addr=%q", cfg.SocksAddr)
				}
				if cfg.HTTPAddr != "" && !IsLoopbackListenAddr(cfg.HTTPAddr) {
					t.Fatalf("CO-01: JSON import allowed non-loopback http_addr=%q", cfg.HTTPAddr)
				}
			}
			for _, rule := range cfg.DirectDomains {
				if rerr := ValidateDirectDomainRule(rule); rerr != nil {
					t.Fatalf("CO-01: ParseURI allowed invalid direct_domains rule %q: %v", rule, rerr)
				}
			}
			if cfg.StrictMode && cfg.SplitTunnel {
				t.Fatalf("CO-01: StrictMode did not disable SplitTunnel")
			}
		}

		if cfg, err := LoadLocalConfigJSON([]byte(input)); err == nil {
			if cfg.XHTTPInsecureSkipVerify || cfg.MailInsecurePlainTCP {
				t.Fatalf("LoadLocalConfigJSON permitted test-only insecure flag")
			}
			if cfg.SocksAddr != "" && !IsLoopbackListenAddr(cfg.SocksAddr) {
				t.Fatalf("LoadLocalConfigJSON allowed non-loopback socks_addr=%q", cfg.SocksAddr)
			}
			if cfg.HTTPAddr != "" && !IsLoopbackListenAddr(cfg.HTTPAddr) {
				t.Fatalf("LoadLocalConfigJSON allowed non-loopback http_addr=%q", cfg.HTTPAddr)
			}
			for _, rule := range cfg.DirectDomains {
				if rerr := ValidateDirectDomainRule(rule); rerr != nil {
					t.Fatalf("LoadLocalConfigJSON allowed invalid direct_domains rule %q: %v", rule, rerr)
				}
			}
		}
	})
}

// FuzzProxyParsers fuzzes local SOCKS5/HTTP proxy handlers and UDP datagram framing parsers (P1 Fuzz Target).
func FuzzProxyParsers(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x01, 0xbb})
	f.Add([]byte("CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nOrigin: https://evil.test\r\n\r\n"))
	f.Add([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nSec-Fetch-Mode: cors\r\n\r\n"))
	f.Add([]byte{UDPAtypIPv4, 1, 1, 1, 1, 0x00, 0x35, 0x00, 0x04, 't', 'e', 's', 't'})
	f.Add([]byte{0x00, 0x00, 0x00, UDPAtypIPv4, 8, 8, 8, 8, 0x00, 0x35, 'h', 'i'})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8<<10 {
			return
		}

		// 1. UDP datagram framing parsers (never panic; valid addr when err==nil)
		if addr, payload, err := decodeUDPDatagramBytes(data); err == nil {
			if !addr.IsValid() || len(payload) > MaxUDPPayloadSize {
				t.Fatalf("decodeUDPDatagramBytes produced invalid output: addr=%+v len=%d", addr, len(payload))
			}
		}
		if dst, _, ok := parseSOCKS5UDPHeader(data); ok {
			if !dst.IsValid() {
				t.Fatalf("parseSOCKS5UDPHeader produced invalid dst: %+v", dst)
			}
		}
		var tmp [8192]byte
		_, _, _ = ReadUDPDatagram(bytes.NewReader(data), tmp[:])
		_, _ = ParseUDPAddr(string(data))

		// 2. SOCKS5 & HTTP proxy connection parsers over bounded in-memory pipes
		denyDial := func(target string) (io.ReadWriteCloser, error) {
			if blocked, _ := isLocalProxyTargetBlocked(target, nil); blocked {
				t.Fatalf("CL-06: blocked target %q reached dialFn!", target)
			}
			return nil, errors.New("fuzz dial rejected")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		runPipe := func(handler func(net.Conn)) {
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				handler(c2)
			}()
			_ = c1.SetDeadline(time.Now().Add(150 * time.Millisecond))
			go func() {
				_, _ = io.Copy(io.Discard, c1)
			}()
			_, _ = c1.Write(data)
			_ = c1.Close()
			<-done
		}

		runPipe(func(c net.Conn) {
			handleSOCKS5Conn(ctx, c, denyDial, nil, nil, nil, nil, nil, nil)
		})
		runPipe(func(c net.Conn) {
			handleHTTPProxyConn(ctx, c, denyDial, nil, nil, nil, nil, nil)
		})
	})
}
