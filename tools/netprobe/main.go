// Command netprobe measures how an access network treats Reality-style ClientHellos.
//
// It sends the same Chrome 133 ClientHello as the production dialer, but WITHOUT any
// credentials: a Reality listener splices unauthenticated hellos to its donor, so any TLS
// answer already proves that the ClientHello survived the path. Trials are shuffled so that
// slow drifts of the network do not masquerade as an effect of one desync mode.
//
// Build for a phone: GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o netprobe ./tools/netprobe
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/aether/reality"
)

// Result is one JSONL output line.
type Result struct {
	Test      string  `json:"test"`
	Time      string  `json:"time"`
	Target    string  `json:"target"`
	SNI       string  `json:"sni,omitempty"`
	Mode      string  `json:"mode,omitempty"`
	PQ        bool    `json:"pq,omitempty"`
	Outcome   string  `json:"outcome"`
	ConnectMs float64 `json:"connect_ms,omitempty"`
	ReplyMs   float64 `json:"reply_ms,omitempty"`
	Reply     string  `json:"reply,omitempty"`
	Bytes     int64   `json:"bytes,omitempty"`
	TotalMs   float64 `json:"total_ms,omitempty"`
	LeafCN    string  `json:"leaf_cn,omitempty"`
	Err       string  `json:"err,omitempty"`

	Attempts []string `json:"attempts,omitempty"`
}

// firstReplyConn records when the first inbound bytes arrive and what TLS record type they carry.
type firstReplyConn struct {
	net.Conn
	started time.Time
	replyNs atomic.Int64
	recType atomic.Int32
	rx      atomic.Int64
}

func (c *firstReplyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rx.Add(int64(n))
		if c.replyNs.CompareAndSwap(0, int64(time.Since(c.started))) {
			c.recType.Store(int32(p[0]))
		}
	}
	return n, err
}

// NetConn lets reality.NewDesyncConn reach the raw socket for MSG_OOB.
func (c *firstReplyConn) NetConn() net.Conn { return c.Conn }

func (c *firstReplyConn) replyName() string {
	switch c.recType.Load() {
	case 0:
		return ""
	case 0x16:
		return "server_hello"
	case 0x15:
		return "alert"
	default:
		return fmt.Sprintf("0x%02x", c.recType.Load())
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func classify(err error, c *firstReplyConn) string {
	if c != nil && c.replyNs.Load() > 0 {
		return "pass"
	}
	if err == nil {
		return "pass"
	}
	if reality.IsClientHelloRSTOrEOF(err) {
		return "rst"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "timeout"
	}
	return "error"
}

func wrapMode(raw net.Conn, mode string) net.Conn {
	switch mode {
	case "none":
		return raw
	case "split_sni", "oob_first", "disorder", "disorder_oob":
		return &experimentalConn{Conn: raw, mode: mode}
	default:
		return reality.NewDesyncConn(raw, mode, 0, 0)
	}
}

// handshake runs one uTLS handshake. The returned conn is non-nil only on success.
func handshake(addr, sni, mode string, pq bool, timeout time.Duration) (*utls.UConn, *firstReplyConn, Result) {
	res := Result{Time: time.Now().UTC().Format(time.RFC3339), Target: addr, SNI: sni, Mode: mode, PQ: pq}
	start := time.Now()
	raw, err := netutil.NewNoMPTCPDialer(timeout).Dial("tcp", addr)
	if err != nil {
		res.Outcome, res.Err = "tcp_"+classify(err, nil), err.Error()
		return nil, nil, res
	}
	res.ConnectMs = ms(time.Since(start))
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	spec, _, err := reality.ChooseClientHelloSpecForMode(reality.OSProfileAuto, !pq)
	if err != nil {
		_ = raw.Close()
		res.Outcome, res.Err = "error", err.Error()
		return nil, nil, res
	}
	fc := &firstReplyConn{Conn: raw, started: time.Now()}
	// The peer is an unauthenticated donor splice: nothing confidential is sent, so skip WebPKI.
	uc := utls.UClient(wrapMode(fc, mode), &utls.Config{
		ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"},
	}, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		res.Outcome, res.Err = "error", err.Error()
		return nil, nil, res
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err = uc.HandshakeContext(ctx)
	res.Outcome = classify(err, fc)
	res.Reply = fc.replyName()
	res.ReplyMs = ms(time.Duration(fc.replyNs.Load()))
	if err != nil {
		res.Err = err.Error()
		_ = raw.Close()
		return nil, fc, res
	}
	if certs := uc.ConnectionState().PeerCertificates; len(certs) > 0 {
		res.LeafCN = certs[0].Subject.CommonName
	}
	return uc, fc, res
}

// bulk downloads over one connection until want bytes arrive or the leg goes silent for idle.
func bulk(addr, sni, host, path, mode string, want int64, timeout, idle time.Duration) Result {
	uc, fc, res := handshake(addr, sni, mode, false, timeout)
	res.Test = "bulk"
	if uc == nil {
		return res
	}
	defer uc.Close()
	if p := uc.ConnectionState().NegotiatedProtocol; p != "h2" {
		res.Outcome, res.Err = "error", "alpn="+p
		return res
	}
	start := time.Now()
	cc, err := (&http2.Transport{}).NewClientConn(uc)
	if err != nil {
		res.Outcome, res.Err = "error", err.Error()
		return res
	}
	done := make(chan error, 1)
	go func() {
		for fc.rx.Load() < want {
			req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
			if err != nil {
				done <- err
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := cc.RoundTrip(req)
			if err != nil {
				done <- err
				return
			}
			n, err := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				done <- err
				return
			}
			if n < 1024 {
				done <- fmt.Errorf("short body %d status %d", n, resp.StatusCode)
				return
			}
		}
		done <- nil
	}()
	last, lastAt := int64(-1), time.Now()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			res.Outcome = "complete"
			if err != nil {
				res.Outcome, res.Err = "bulk_"+classify(err, nil), err.Error()
			}
			res.Bytes, res.TotalMs = fc.rx.Load(), ms(time.Since(start))
			return res
		case <-tick.C:
			if cur := fc.rx.Load(); cur != last {
				last, lastAt = cur, time.Now()
			} else if time.Since(lastAt) > idle {
				res.Outcome, res.Bytes, res.TotalMs = "frozen", cur, ms(lastAt.Sub(start))
				return res
			}
		}
	}
}

// quicVN sends a 1200-byte long-header packet with a reserved version; any RFC 9000 server
// must answer with Version Negotiation, which proves that UDP works in both directions.
func quicVN(addr string, timeout time.Duration) Result {
	res := Result{Test: "quic_vn", Time: time.Now().UTC().Format(time.RFC3339), Target: addr}
	c, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		res.Outcome, res.Err = "error", err.Error()
		return res
	}
	defer c.Close()
	pkt := make([]byte, 1200)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc0
	binary.BigEndian.PutUint32(pkt[1:5], 0x1a2a3a4a)
	pkt[5] = 8
	pkt[14] = 8
	start := time.Now()
	if _, err := c.Write(pkt); err != nil {
		res.Outcome, res.Err = "error", err.Error()
		return res
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		res.Outcome, res.Err = classify(err, nil), err.Error()
		return res
	}
	res.ReplyMs, res.Bytes = ms(time.Since(start)), int64(n)
	res.Outcome = "pass"
	if n < 7 || binary.BigEndian.Uint32(buf[1:5]) != 0 {
		res.Outcome = "unexpected_reply"
	}
	return res
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func main() {
	var (
		test    = flag.String("test", "hello", "hello | bulk | quic | engine (client config JSON on stdin; -targets are host:port behind the tunnel)")
		targets = flag.String("targets", "", "comma-separated ip:port list")
		snis    = flag.String("snis", "", "comma-separated SNI list")
		modes   = flag.String("modes", "none", "comma-separated: none,tlsrec_soft,tlsrec,tcp_split,tcp_oob,tlsrec+split,split_sni,oob_first,disorder,disorder_oob")
		pq      = flag.Bool("pq", false, "send the 2-segment X25519MLKEM768 ClientHello")
		pqModes = flag.String("pq-modes", "", "optional comma-separated bool list (e.g. false,true) for randomized C5 OuterPQ A/B interleaving")
		repeat  = flag.Int("n", 1, "repeats per cell")
		timeout = flag.Duration("timeout", 5*time.Second, "TCP connect and handshake timeout")
		gap     = flag.Duration("gap", 200*time.Millisecond, "pause between trials")
		host    = flag.String("host", "", "bulk: HTTP authority (defaults to the SNI)")
		path    = flag.String("path", "/", "bulk: path to download")
		want    = flag.Int64("bytes", 512<<10, "bulk: stop after this many received bytes")
		idle    = flag.Duration("idle", 6*time.Second, "bulk: silence that counts as a freeze")
	)
	flag.Parse()

	var cfg core.Config
	if *test == "engine" {
		var err error
		if cfg, err = readConfig(os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "netprobe: reading config from stdin:", err)
			os.Exit(2)
		}
	}

	pqList := []bool{*pq}
	if strings.TrimSpace(*pqModes) != "" {
		pqList = nil
		for _, tok := range list(*pqModes) {
			pqList = append(pqList, strings.EqualFold(tok, "true") || tok == "1")
		}
	}

	var trials []func() Result
	for _, addr := range list(*targets) {
		for i := 0; i < *repeat; i++ {
			if *test == "engine" {
				trials = append(trials, func() Result { return engineCold(cfg, addr, *timeout) })
				continue
			}
			if *test == "quic" {
				trials = append(trials, func() Result { return quicVN(addr, *timeout) })
				continue
			}
			for _, sni := range list(*snis) {
				for _, mode := range list(*modes) {
					for _, usePQ := range pqList {
						a, s, m, p := addr, sni, mode, usePQ
						switch *test {
						case "hello":
							trials = append(trials, func() Result {
								uc, _, res := handshake(a, s, m, p, *timeout)
								if uc != nil {
									_ = uc.Close()
								}
								res.Test = "hello"
								return res
							})
						case "bulk":
							h := *host
							if h == "" {
								h = s
							}
							trials = append(trials, func() Result {
								return bulk(a, s, h, *path, m, *want, *timeout, *idle)
							})
						}
					}
				}
			}
		}
	}
	if len(trials) == 0 {
		fmt.Fprintln(os.Stderr, "netprobe: nothing to do; check -test, -targets and -snis")
		os.Exit(2)
	}
	mrand.Shuffle(len(trials), func(i, j int) { trials[i], trials[j] = trials[j], trials[i] })
	enc := json.NewEncoder(os.Stdout)
	for _, run := range trials {
		_ = enc.Encode(run())
		time.Sleep(*gap)
	}
}
