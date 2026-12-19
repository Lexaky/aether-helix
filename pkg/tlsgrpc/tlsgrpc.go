package tlsgrpc

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
	"proto-lab/pkg/maybenot"
)

// Baseline B: TLS + HTTP/2 gRPC-style bidirectional tunnel with Chrome uTLS fingerprint.
// Mirrors the user's current TLS+gRPC+fingerprint baseline, and also supports wrapping
// the inner stream with a Maybenot PFSM profile for controlled A/B comparison.

func ListenAndServe(addr string, cert tls.Certificate, shaperProfile maybenot.Profile) (*http.Server, net.Listener, error) {
	mux := http.NewServeMux()
	// Legitimate cover site for active probes / benign traffic
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body><h1>Edge Service Operational</h1></body></html>"))
	})

	// Bidirectional HTTP/2 gRPC-like endpoint
	mux.HandleFunc("/grpc.tunnel.v1.ProxyService/Stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Lab-Auth") != "proto-lab-grpc" {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Encoding", "identity")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		rw := &h2ServerStream{
			r:       r.Body,
			w:       w,
			flusher: flusher,
			done:    make(chan struct{}),
		}
		var stream io.ReadWriteCloser = rw
		if shaperProfile != maybenot.ProfileOff && shaperProfile != "" {
			stream = maybenot.NewShapedConn(rw, shaperProfile)
		}
		common.HandleTunnelStream(stream)
		<-rw.done
	})

	srv := &http.Server{Handler: mux}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		return nil, nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, nil, err
	}
	go func() { _ = srv.Serve(ln) }()
	return srv, ln, nil
}

type h2ServerStream struct {
	r       io.ReadCloser
	w       http.ResponseWriter
	flusher http.Flusher
	wmu     sync.Mutex
	closed  bool
	done    chan struct{}
	once    sync.Once
}

func (s *h2ServerStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *h2ServerStream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := s.w.Write(p)
	if err == nil {
		s.flusher.Flush()
	}
	return n, err
}
func (s *h2ServerStream) Close() error {
	s.wmu.Lock()
	s.closed = true
	s.wmu.Unlock()
	s.once.Do(func() { close(s.done) })
	return s.r.Close()
}
func (s *h2ServerStream) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (s *h2ServerStream) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (s *h2ServerStream) SetDeadline(t time.Time) error      { return nil }
func (s *h2ServerStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *h2ServerStream) SetWriteDeadline(t time.Time) error { return nil }

// DialUTLS establishes a Chrome-fingerprinted uTLS connection with ALPN h2.
// Uses HelloChrome_120 (single-segment ~517B ClientHello) to avoid triggering
// the live ISP/TSPU 3-strike multi-segment PQ-ClientHello (>1440B) blackhole we discovered!
func DialUTLS(ctx context.Context, addr, sni string) (net.Conn, error) {
	raw, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	uconn := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}, utls.HelloChrome_120)
	if err := uconn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return uconn, nil
}

// ClientStream opens a bidirectional HTTP/2 gRPC stream over uTLS Chrome fingerprint.
type ClientStream struct {
	tr   *http2.Transport
	pw   *io.PipeWriter
	resp *http.Response
	once sync.Once
}

func DialStream(ctx context.Context, addr, sni string, shaperProfile maybenot.Profile) (net.Conn, error) {
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, a string, _ *tls.Config) (net.Conn, error) {
			return DialUTLS(ctx, addr, sni)
		},
	}
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("https://%s/grpc.tunnel.v1.ProxyService/Stream", sni), pr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("X-Lab-Auth", "proto-lab-grpc")

	// Start request asynchronously because server sends response headers after receiving POST headers
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

	select {
	case err := <-errCh:
		pw.Close()
		return nil, err
	case resp := <-respCh:
		if resp.StatusCode != http.StatusOK {
			pw.Close()
			resp.Body.Close()
			return nil, fmt.Errorf("grpc status %d", resp.StatusCode)
		}
		base := &ClientStream{tr: tr, pw: pw, resp: resp}
		if shaperProfile != maybenot.ProfileOff && shaperProfile != "" {
			return maybenot.NewShapedConn(base, shaperProfile), nil
		}
		return base, nil
	case <-time.After(10 * time.Second):
		pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("grpc dial timeout")
	}
}

func (c *ClientStream) Read(p []byte) (int, error)  { return c.resp.Body.Read(p) }
func (c *ClientStream) Write(p []byte) (int, error) { return c.pw.Write(p) }
func (c *ClientStream) Close() error {
	c.once.Do(func() {
		_ = c.pw.Close()
		_ = c.resp.Body.Close()
		if c.tr != nil {
			c.tr.CloseIdleConnections()
		}
	})
	return nil
}
func (c *ClientStream) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *ClientStream) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *ClientStream) SetDeadline(t time.Time) error      { return nil }
func (c *ClientStream) SetReadDeadline(t time.Time) error  { return nil }
func (c *ClientStream) SetWriteDeadline(t time.Time) error { return nil }
