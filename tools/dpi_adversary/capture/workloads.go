package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/core"
	"proto-lab/pkg/aether/h2connect"
	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/reality"
)

// =============================================================================
// Realistic Chrome 133 uTLS + Chrome Desktop HTTP/2 Client (Benign Control)
// =============================================================================

type chromeH2Client struct {
	conn     net.Conn
	bw       *bufio.Writer
	fr       *http2.Framer
	alpn     string
	nextSID  uint32
	wMu      sync.Mutex
	rMu      sync.Mutex
	hpackDec *hpack.Decoder
}

func dialChromeH2(ctx context.Context, dialAddr, sni string) (*chromeH2Client, error) {
	conn, alpn, err := dialPlainChrome133(ctx, dialAddr, sni, true)
	if err != nil {
		return nil, err
	}
	cli := &chromeH2Client{
		conn:     conn,
		bw:       bufio.NewWriterSize(conn, 64*1024),
		alpn:     alpn,
		nextSID:  1,
		hpackDec: hpack.NewDecoder(65536, nil),
	}
	if alpn == "h2" {
		br := bufio.NewReaderSize(conn, 64*1024)
		cli.fr = http2.NewFramer(cli.bw, br)
		cli.fr.SetMaxReadFrameSize(65536)
		cli.fr.ReadMetaHeaders = cli.hpackDec
		cli.fr.MaxHeaderListSize = 262144

		// Exact Chrome 133 Desktop HTTP/2 preface + SETTINGS + WINDOW_UPDATE
		_, _ = cli.bw.WriteString(http2.ClientPreface)
		_ = cli.fr.WriteSettings(
			http2.Setting{ID: http2.SettingHeaderTableSize, Val: 65536},
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6291456},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 262144},
		)
		_ = cli.fr.WriteWindowUpdate(0, 15663105)
		if err := cli.bw.Flush(); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return cli, nil
}

func (c *chromeH2Client) Close() error {
	return c.conn.Close()
}

func (c *chromeH2Client) DoRequest(method, host, path string, reqBody []byte, timeout time.Duration) (int, int, error) {
	_ = c.conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	if c.alpn != "h2" {
		// HTTP/1.1 fallback
		var req bytes.Buffer
		fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36\r\nAccept: */*\r\n", method, path, host)
		if len(reqBody) > 0 {
			fmt.Fprintf(&req, "Content-Length: %d\r\nContent-Type: application/json\r\n", len(reqBody))
		}
		req.WriteString("\r\n")
		req.Write(reqBody)
		if _, err := c.conn.Write(req.Bytes()); err != nil {
			return 0, 0, err
		}
		br := bufio.NewReader(c.conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return 0, 0, err
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, int(n), nil
	}

	c.wMu.Lock()
	sid := c.nextSID
	c.nextSID += 2
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	wh := func(k, v string) { _ = enc.WriteField(hpack.HeaderField{Name: k, Value: v}) }
	wh(":method", method)
	wh(":authority", host)
	wh(":scheme", "https")
	wh(":path", path)
	wh("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	wh("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	wh("accept-language", "en-US,en;q=0.9")
	wh("sec-fetch-site", "none")
	wh("sec-fetch-mode", "navigate")
	wh("sec-fetch-dest", "document")
	if len(reqBody) > 0 {
		wh("content-type", "application/json")
		wh("content-length", strconv.Itoa(len(reqBody)))
	}
	err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      sid,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
		EndStream:     len(reqBody) == 0,
	})
	if err == nil && len(reqBody) > 0 {
		rem := reqBody
		for len(rem) > 0 {
			chunk := rem
			if len(chunk) > 16384 {
				chunk = chunk[:16384]
			}
			rem = rem[len(chunk):]
			err = c.fr.WriteData(sid, len(rem) == 0, chunk)
			if err != nil {
				break
			}
		}
	}
	if err == nil {
		err = c.bw.Flush()
	}
	c.wMu.Unlock()
	if err != nil {
		return 0, 0, err
	}

	// Read frames until EndStream on sid
	c.rMu.Lock()
	defer c.rMu.Unlock()
	status := 0
	totalBody := 0
	connUnacked := uint32(0)
	streamUnacked := uint32(0)
	for {
		f, ferr := c.fr.ReadFrame()
		if ferr != nil {
			return status, totalBody, ferr
		}
		switch fr := f.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				c.wMu.Lock()
				_ = c.fr.WriteSettingsAck()
				_ = c.bw.Flush()
				c.wMu.Unlock()
			}
		case *http2.PingFrame:
			if !fr.IsAck() {
				c.wMu.Lock()
				_ = c.fr.WritePing(true, fr.Data)
				_ = c.bw.Flush()
				c.wMu.Unlock()
			}
		case *http2.MetaHeadersFrame:
			if fr.StreamID == sid {
				for _, hf := range fr.Fields {
					if hf.Name == ":status" {
						status, _ = strconv.Atoi(hf.Value)
					}
				}
				if fr.StreamEnded() {
					return status, totalBody, nil
				}
			}
		case *http2.DataFrame:
			n := uint32(len(fr.Data()))
			if fr.StreamID == sid {
				totalBody += int(n)
			}
			if n > 0 {
				connUnacked += n
				streamUnacked += n
				if connUnacked >= 262144 {
					c.wMu.Lock()
					_ = c.fr.WriteWindowUpdate(0, connUnacked)
					if !fr.StreamEnded() && streamUnacked >= 262144 {
						_ = c.fr.WriteWindowUpdate(sid, streamUnacked)
						streamUnacked = 0
					}
					_ = c.bw.Flush()
					c.wMu.Unlock()
					connUnacked = 0
				}
			}
			if fr.StreamID == sid && fr.StreamEnded() {
				return status, totalBody, nil
			}
		case *http2.RSTStreamFrame:
			if fr.StreamID == sid {
				return status, totalBody, fmt.Errorf("h2 rst stream: %v", fr.ErrCode)
			}
		case *http2.GoAwayFrame:
			return status, totalBody, io.EOF
		}
	}
}

// =============================================================================
// Local Realistic Workload Servers (Plain HTTP/1.1 + TLS 1.3 HTTP/2)
// =============================================================================

type workloadServers struct {
	httpAddr   string
	httpsAddr  string
	httpSrv    *http.Server
	httpsSrv   *http.Server
	bulkBlob   []byte
	htmlBlob   []byte
	cssBlob    []byte
	jsBlob     []byte
	imgBlob    []byte
}

func startWorkloadServers() (*workloadServers, error) {
	rng := mrand.New(mrand.NewSource(727272))
	bulk := make([]byte, 2500*1024) // 2.5 MB realistic compressed/binary download
	for i := range bulk {
		bulk[i] = byte(rng.Intn(256))
	}
	html := bytes.Repeat([]byte("<article><h2>Article</h2><p>Realistic web content paragraph with HTML markup.</p></article>\n"), 380) // ~34 KB
	css := bytes.Repeat([]byte(".box-item{display:flex;padding:12px;margin:6px;border-radius:8px;}\n"), 180)                            // ~12 KB
	js := bytes.Repeat([]byte("function handleEvent(e){return e&&e.target?e.target.value:null;}\n"), 750)                              // ~44 KB
	img := make([]byte, 28*1024)
	for i := range img {
		img[i] = byte(rng.Intn(256))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(html)
	})
	mux.HandleFunc("/assets/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = w.Write(css)
	})
	mux.HandleFunc("/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write(js)
	})
	mux.HandleFunc("/assets/hero.webp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/webp")
		_, _ = w.Write(img)
	})
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		sz := 420
		if q := r.URL.Query().Get("sz"); q != "" {
			if v, err := strconv.Atoi(q); err == nil && v >= 64 && v <= 65536 {
				sz = v
			}
		}
		w.Header().Set("Content-Type", "application/json")
		pad := strings.Repeat("a", max(0, sz-40))
		fmt.Fprintf(w, `{"ok":true,"ts":%d,"data":"%s"}`, time.Now().UnixMilli(), pad)
	})
	mux.HandleFunc("/bulk", func(w http.ResponseWriter, r *http.Request) {
		sz := len(bulk)
		if q := r.URL.Query().Get("bytes"); q != "" {
			if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= len(bulk) {
				sz = v
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(sz))
		_, _ = w.Write(bulk[:sz])
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		sz := 160
		if q := r.URL.Query().Get("sz"); q != "" {
			if v, err := strconv.Atoi(q); err == nil && v >= 32 && v <= 4096 {
				sz = v
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"pong":"%s"}`, strings.Repeat("x", max(0, sz-14)))
	})

	// Plain HTTP/1.1 server (for tunnel inner plaintext HTTP workloads)
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { _ = httpSrv.Serve(httpLn) }()

	// Real TLS 1.3 + HTTP/2 server (with realistic ~3.2KB cert size!) for matched control & TLS-in-TLS!
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		_ = httpSrv.Close()
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	padBytes := make([]byte, 2650) // yields ~3.2 KB encrypted Certificate record matching real CDN chains!
	_, _ = rand.Read(padBytes)
	extVal, _ := asn1.Marshal(padBytes)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "workload.example.net"},
		DNSNames:     []string{"workload.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
			Value: extVal,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		_ = httpSrv.Close()
		return nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	httpsSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	_ = http2.ConfigureServer(httpsSrv, &http2.Server{
		MaxUploadBufferPerConnection: 8 << 20,
		MaxUploadBufferPerStream:     2 << 20,
	})
	rawHTTPSLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpSrv.Close()
		return nil, err
	}
	httpsLn := tls.NewListener(rawHTTPSLn, &tls.Config{
		Certificates:                []tls.Certificate{cert},
		MinVersion:                  tls.VersionTLS13,
		NextProtos:                  []string{"h2", "http/1.1"},
		DynamicRecordSizingDisabled: true,
	})
	go func() { _ = httpsSrv.Serve(httpsLn) }()

	return &workloadServers{
		httpAddr:  httpLn.Addr().String(),
		httpsAddr: rawHTTPSLn.Addr().String(),
		httpSrv:   httpSrv,
		httpsSrv:  httpsSrv,
		bulkBlob:  bulk,
		htmlBlob:  html,
		cssBlob:   css,
		jsBlob:    js,
		imgBlob:   img,
	}, nil
}

func (ws *workloadServers) Close() {
	_ = ws.httpSrv.Close()
	_ = ws.httpsSrv.Close()
}

// =============================================================================
// Workload Runners (Both over Tunnel DialFunc and Direct Control)
// =============================================================================

type rwcAsNetConn struct{ io.ReadWriteCloser }

func (rwcAsNetConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (rwcAsNetConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (rwcAsNetConn) SetDeadline(t time.Time) error      { return nil }
func (rwcAsNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (rwcAsNetConn) SetWriteDeadline(t time.Time) error { return nil }

func newTunneledHTTPClient(dialTarget func(target string) (io.ReadWriteCloser, error), isTLS bool, sni string) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			st, err := dialTarget(addr)
			if err != nil {
				return nil, err
			}
			return rwcAsNetConn{st}, nil
		},
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		},
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     45 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 25 * time.Second}
}

func runWorkloadOverTunnel(dialTarget func(string) (io.ReadWriteCloser, error), ws *workloadServers, workload string, seed int64, isHuma bool) error {
	rng := mrand.New(mrand.NewSource(seed))
	switch workload {
	case "web_html":
		cli := newTunneledHTTPClient(dialTarget, false, "")
		defer cli.CloseIdleConnections()
		base := "http://" + ws.httpAddr
		paths := []string{"/", "/assets/style.css", "/assets/app.js", "/api/v1/items?sz=1800", "/assets/hero.webp"}
		if isHuma {
			paths = []string{"/", "/assets/style.css", "/api/v1/items?sz=1800"}
		}
		for i, p := range paths {
			resp, err := cli.Get(base + p)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if i < len(paths)-1 {
				time.Sleep(time.Duration(15+rng.Intn(30)) * time.Millisecond)
			}
		}
		return nil

	case "json_api":
		cli := newTunneledHTTPClient(dialTarget, false, "")
		defer cli.CloseIdleConnections()
		base := "http://" + ws.httpAddr
		nReq := 10
		if isHuma {
			nReq = 5
		}
		for i := 0; i < nReq; i++ {
			reqSz := 180 + rng.Intn(650)
			respSz := 320 + rng.Intn(2800)
			body := bytes.Repeat([]byte("j"), reqSz)
			resp, err := cli.Post(fmt.Sprintf("%s/api/v1/items?sz=%d", base, respSz), "application/json", bytes.NewReader(body))
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			time.Sleep(time.Duration(25+rng.Intn(55)) * time.Millisecond)
		}
		return nil

	case "bulk_download":
		cli := newTunneledHTTPClient(dialTarget, false, "")
		defer cli.CloseIdleConnections()
		sz := 2500 * 1024
		if isHuma {
			sz = 256 * 1024 // Huma GET-polling is slow; 256 KB still emits ~8-15 cover asset chunks
		}
		resp, err := cli.Get(fmt.Sprintf("http://%s/bulk?bytes=%d", ws.httpAddr, sz))
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return err

	case "interactive":
		cli := newTunneledHTTPClient(dialTarget, false, "")
		defer cli.CloseIdleConnections()
		base := "http://" + ws.httpAddr
		nReq := 12
		if isHuma {
			nReq = 5
		}
		for i := 0; i < nReq; i++ {
			reqSz := 40 + rng.Intn(280)
			respSz := 80 + rng.Intn(720)
			body := bytes.Repeat([]byte("k"), reqSz)
			resp, err := cli.Post(fmt.Sprintf("%s/ping?sz=%d", base, respSz), "application/json", bytes.NewReader(body))
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			time.Sleep(time.Duration(65+rng.Intn(120)) * time.Millisecond)
		}
		return nil

	case "idle_30s":
		// Open 1 small initial exchange so stream/session is fully active, then stay COMPLETELY IDLE for 30s!
		cli := newTunneledHTTPClient(dialTarget, false, "")
		defer cli.CloseIdleConnections()
		resp, err := cli.Get(fmt.Sprintf("http://%s/ping?sz=120", ws.httpAddr))
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		time.Sleep(30 * time.Second)
		return nil

	case "tls_in_tls":
		// Inner REAL Chrome 133 TLS 1.3 handshake + HTTP/2 fetch THROUGH the tunnel!
		// Alternate between local realistic TLS 1.3 server (3.2KB cert) and real external www.microsoft.com:443!
		targetAddr := ws.httpsAddr
		targetSNI := "workload.example.net"
		paths := []string{"/", "/assets/style.css", "/api/v1/items?sz=900"}
		if seed%2 == 1 && !isHuma {
			targetAddr = "www.microsoft.com:443"
			targetSNI = "www.microsoft.com"
			paths = []string{"/robots.txt"}
		}
		// Run 2 sequential inner TLS 1.3 handshakes over the SAME outer tunnel leg to test repeated TLS-in-TLS detection!
		rounds := 2
		if isHuma {
			rounds = 1
		}
		for r := 0; r < rounds; r++ {
			st, err := dialTarget(targetAddr)
			if err != nil {
				return err
			}
			innerConn := rwcAsNetConn{st}
			uconn := utls.UClient(innerConn, &utls.Config{
				ServerName:                  targetSNI,
				InsecureSkipVerify:          true,
				NextProtos:                  []string{"http/1.1"},
				DynamicRecordSizingDisabled: true,
			}, utls.HelloChrome_133)
			if err := uconn.Handshake(); err != nil {
				_ = st.Close()
				return fmt.Errorf("inner tls handshake: %w", err)
			}
			for _, p := range paths {
				_, err = fmt.Fprintf(uconn, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", p, targetSNI)
				if err != nil {
					break
				}
				buf := make([]byte, 8192)
				for {
					_, rerr := uconn.Read(buf)
					if rerr != nil {
						break
					}
				}
				break // Connection: close
			}
			_ = uconn.Close()
			if r < rounds-1 {
				time.Sleep(250 * time.Millisecond)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown workload %s", workload)
}

// =============================================================================
// Benign Control Captures (Real Public Internet HTTPS/H2 + Matched Local H2)
// =============================================================================

type publicTarget struct {
	host      string
	addr      string
	htmlPaths []string
	apiPaths  []string
	interPath string
}

var realPublicTargets = []publicTarget{
	{
		host:      "www.microsoft.com",
		addr:      "www.microsoft.com:443",
		htmlPaths: []string{"/robots.txt", "/favicon.ico", "/en-us/"},
		apiPaths:  []string{"/robots.txt", "/favicon.ico", "/robots.txt", "/favicon.ico", "/robots.txt"},
		interPath: "/robots.txt",
	},
	{
		host:      "www.cloudflare.com",
		addr:      "www.cloudflare.com:443",
		htmlPaths: []string{"/", "/cdn-cgi/trace", "/robots.txt", "/favicon.ico"},
		apiPaths:  []string{"/cdn-cgi/trace", "/cdn-cgi/trace", "/robots.txt", "/cdn-cgi/trace", "/cdn-cgi/trace"},
		interPath: "/cdn-cgi/trace",
	},
	{
		host:      "www.apple.com",
		addr:      "www.apple.com:443",
		htmlPaths: []string{"/", "/robots.txt", "/favicon.ico"},
		apiPaths:  []string{"/robots.txt", "/favicon.ico", "/robots.txt", "/favicon.ico", "/robots.txt"},
		interPath: "/robots.txt",
	},
	{
		host:      "ya.ru",
		addr:      "ya.ru:443",
		htmlPaths: []string{"/", "/robots.txt", "/favicon.ico"},
		apiPaths:  []string{"/robots.txt", "/favicon.ico", "/robots.txt", "/favicon.ico"},
		interPath: "/robots.txt",
	},
	{
		host:      "cdn.jsdelivr.net",
		addr:      "cdn.jsdelivr.net:443",
		htmlPaths: []string{"/npm/react@18/package.json", "/npm/react@18/umd/react.production.min.js", "/npm/react-dom@18/package.json"},
		apiPaths:  []string{"/npm/react@18/package.json", "/npm/lodash@4/package.json", "/npm/axios@1/package.json", "/npm/vue@3/package.json", "/npm/zod@3/package.json"},
		interPath: "/npm/react@18/package.json",
	},
	{
		host:      "en.wikipedia.org",
		addr:      "en.wikipedia.org:443",
		htmlPaths: []string{"/wiki/Transport_Layer_Security", "/robots.txt"},
		apiPaths:  []string{"/api/rest_v1/page/summary/Transport_Layer_Security", "/api/rest_v1/page/summary/HTTP/2", "/api/rest_v1/page/summary/QUIC", "/api/rest_v1/page/summary/X25519"},
		interPath: "/api/rest_v1/page/summary/HTTP/2",
	},
}

func capturePublicBenignControls(jsonlPath string) int {
	log.Printf("[Traces] Capturing REAL public internet HTTPS/H2 benign controls...")
	rng := mrand.New(mrand.NewSource(9001))
	count := 0

	captureOne := func(host, addr, workload string, fn func(cli *chromeH2Client) error) {
		tap, err := NewWireTap(addr, jsonlPath, false)
		if err != nil {
			return
		}
		tap.SetMeta(FlowMeta{
			Label:         "benign_https",
			Carrier:       "benign_https",
			Profile:       "chrome133_h2",
			Workload:      workload,
			ControlSource: "public_internet",
			Target:        addr,
			SNI:           host,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		cli, err := dialChromeH2(ctx, tap.Addr(), host)
		cancel()
		if err != nil {
			log.Printf("  [benign public %s %s] dial err: %v", host, workload, err)
			_ = tap.Close()
			return
		}
		if err := fn(cli); err != nil {
			log.Printf("  [benign public %s %s] workload err: %v", host, workload, err)
		}
		_ = cli.Close()
		time.Sleep(80 * time.Millisecond)
		flows := tap.ResetFlows()
		_ = tap.Close()
		count += len(flows)
	}

	// 1. web_html across real sites (18 flows)
	for rep := 0; rep < 3; rep++ {
		for _, t := range realPublicTargets {
			t := t
			captureOne(t.host, t.addr, "web_html", func(cli *chromeH2Client) error {
				for i, p := range t.htmlPaths {
					_, _, err := cli.DoRequest("GET", t.host, p, nil, 10*time.Second)
					if err != nil {
						return err
					}
					if i < len(t.htmlPaths)-1 {
						time.Sleep(time.Duration(20+rng.Intn(40)) * time.Millisecond)
					}
				}
				return nil
			})
		}
	}

	// 2. json_api bursts across real sites (12 flows)
	for rep := 0; rep < 2; rep++ {
		for _, t := range realPublicTargets {
			t := t
			captureOne(t.host, t.addr, "json_api", func(cli *chromeH2Client) error {
				for i, p := range t.apiPaths {
					_, _, err := cli.DoRequest("GET", t.host, p, nil, 10*time.Second)
					if err != nil {
						return err
					}
					if i < len(t.apiPaths)-1 {
						time.Sleep(time.Duration(30+rng.Intn(50)) * time.Millisecond)
					}
				}
				return nil
			})
		}
	}

	// 3. bulk_download from real public CDNs (10 flows: 2-3 MB each!)
	bulkTargets := []struct{ host, addr, path string }{
		{"speed.cloudflare.com", "speed.cloudflare.com:443", "/__down?bytes=2500000"},
		{"speed.cloudflare.com", "speed.cloudflare.com:443", "/__down?bytes=3000000"},
		{"cdn.jsdelivr.net", "cdn.jsdelivr.net:443", "/npm/three@0.160.0/build/three.module.js"},
		{"cdn.jsdelivr.net", "cdn.jsdelivr.net:443", "/npm/echarts@5.5.0/dist/echarts.min.js"},
	}
	for rep := 0; rep < 3; rep++ {
		for _, bt := range bulkTargets {
			bt := bt
			captureOne(bt.host, bt.addr, "bulk_download", func(cli *chromeH2Client) error {
				_, n, err := cli.DoRequest("GET", bt.host, bt.path, nil, 20*time.Second)
				log.Printf("  [benign public bulk] %s%s -> %dB (err=%v)", bt.host, bt.path, n, err)
				return err
			})
		}
	}

	// 4. interactive small bursts to real TLS 1.3 sites (10 flows)
	for rep := 0; rep < 2; rep++ {
		for _, t := range realPublicTargets[:5] {
			t := t
			captureOne(t.host, t.addr, "interactive", func(cli *chromeH2Client) error {
				for i := 0; i < 8; i++ {
					_, _, err := cli.DoRequest("GET", t.host, t.interPath, nil, 8*time.Second)
					if err != nil {
						return err
					}
					time.Sleep(time.Duration(70+rng.Intn(110)) * time.Millisecond)
				}
				return nil
			})
		}
	}

	// 5. idle_30s to real TLS 1.3 sites (5 concurrent 30s idle flows!)
	var wg sync.WaitGroup
	idleMu := sync.Mutex{}
	for _, t := range realPublicTargets[:5] {
		t := t
		wg.Add(1)
		go func() {
			defer wg.Done()
			tap, err := NewWireTap(t.addr, jsonlPath, false)
			if err != nil {
				return
			}
			tap.SetMeta(FlowMeta{
				Label:         "benign_https",
				Carrier:       "benign_https",
				Profile:       "chrome133_h2",
				Workload:      "idle_30s",
				ControlSource: "public_internet",
				Target:        t.addr,
				SNI:           t.host,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			cli, err := dialChromeH2(ctx, tap.Addr(), t.host)
			cancel()
			if err == nil {
				_, _, _ = cli.DoRequest("GET", t.host, t.interPath, nil, 8*time.Second)
				time.Sleep(30 * time.Second)
				_ = cli.Close()
			}
			time.Sleep(100 * time.Millisecond)
			flows := tap.ResetFlows()
			_ = tap.Close()
			idleMu.Lock()
			count += len(flows)
			idleMu.Unlock()
		}()
	}
	wg.Wait()
	log.Printf("[Traces] Captured %d real public internet HTTPS/H2 flows.", count)
	return count
}

func captureMatchedLocalControls(ws *workloadServers, jsonlPath string) int {
	log.Printf("[Traces] Capturing matched-workload local TLS 1.3 Chrome-133+H2 controls...")
	tap, err := NewWireTap(ws.httpsAddr, jsonlPath, false)
	if err != nil {
		return 0
	}
	defer tap.Close()

	rng := mrand.New(mrand.NewSource(4242))
	runOne := func(workload string, fn func(cli *chromeH2Client) error) {
		tap.SetMeta(FlowMeta{
			Label:         "benign_matched_h2",
			Carrier:       "benign_matched_h2",
			Profile:       "chrome133_h2",
			Workload:      workload,
			ControlSource: "matched_h2",
			Target:        ws.httpsAddr,
			SNI:           "workload.example.net",
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cli, err := dialChromeH2(ctx, tap.Addr(), "workload.example.net")
		cancel()
		if err != nil {
			log.Printf("  [matched_h2 %s] dial err: %v", workload, err)
			return
		}
		_ = fn(cli)
		_ = cli.Close()
		time.Sleep(40 * time.Millisecond)
	}

	for i := 0; i < 12; i++ {
		runOne("web_html", func(cli *chromeH2Client) error {
			for j, p := range []string{"/", "/assets/style.css", "/assets/app.js", "/api/v1/items?sz=1800", "/assets/hero.webp"} {
				if _, _, err := cli.DoRequest("GET", "workload.example.net", p, nil, 10*time.Second); err != nil {
					return err
				}
				if j < 4 {
					time.Sleep(time.Duration(15+rng.Intn(30)) * time.Millisecond)
				}
			}
			return nil
		})
	}
	for i := 0; i < 10; i++ {
		runOne("json_api", func(cli *chromeH2Client) error {
			for j := 0; j < 10; j++ {
				reqSz := 180 + rng.Intn(650)
				respSz := 320 + rng.Intn(2800)
				body := bytes.Repeat([]byte("j"), reqSz)
				if _, _, err := cli.DoRequest("POST", "workload.example.net", fmt.Sprintf("/api/v1/items?sz=%d", respSz), body, 10*time.Second); err != nil {
					return err
				}
				time.Sleep(time.Duration(25+rng.Intn(55)) * time.Millisecond)
			}
			return nil
		})
	}
	for i := 0; i < 10; i++ {
		runOne("bulk_download", func(cli *chromeH2Client) error {
			_, _, err := cli.DoRequest("GET", "workload.example.net", "/bulk?bytes=2560000", nil, 15*time.Second)
			return err
		})
	}
	for i := 0; i < 10; i++ {
		runOne("interactive", func(cli *chromeH2Client) error {
			for j := 0; j < 12; j++ {
				reqSz := 40 + rng.Intn(280)
				respSz := 80 + rng.Intn(720)
				body := bytes.Repeat([]byte("k"), reqSz)
				if _, _, err := cli.DoRequest("POST", "workload.example.net", fmt.Sprintf("/ping?sz=%d", respSz), body, 10*time.Second); err != nil {
					return err
				}
				time.Sleep(time.Duration(65+rng.Intn(120)) * time.Millisecond)
			}
			return nil
		})
	}

	// 3 concurrent 30s idle matched controls
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			idleTap, err := NewWireTap(ws.httpsAddr, jsonlPath, false)
			if err != nil {
				return
			}
			idleTap.SetMeta(FlowMeta{
				Label:         "benign_matched_h2",
				Carrier:       "benign_matched_h2",
				Profile:       "chrome133_h2",
				Workload:      "idle_30s",
				ControlSource: "matched_h2",
				Target:        ws.httpsAddr,
				SNI:           "workload.example.net",
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			cli, err := dialChromeH2(ctx, idleTap.Addr(), "workload.example.net")
			cancel()
			if err == nil {
				_, _, _ = cli.DoRequest("GET", "workload.example.net", "/ping?sz=120", nil, 8*time.Second)
				time.Sleep(30 * time.Second)
				_ = cli.Close()
			}
			time.Sleep(100 * time.Millisecond)
			_ = idleTap.Close()
		}()
	}
	wg.Wait()

	flows := tap.ResetFlows()
	log.Printf("[Traces] Captured %d+3 matched local Chrome-133+H2 flows.", len(flows))
	return len(flows) + 3
}

// =============================================================================
// Real Aether-Helix v7.2 Carrier Captures (via core.Server + core.ClientEngine)
// =============================================================================

func runAllCarrierTraces(outDir string) error {
	jsonlPath := filepath.Join(outDir, "wire_traces.jsonl")
	_ = os.Remove(jsonlPath)

	ws, err := startWorkloadServers()
	if err != nil {
		return err
	}
	defer ws.Close()

	// 1. Capture REAL public internet HTTPS/H2 benign baseline + matched local H2 baseline
	pubCnt := capturePublicBenignControls(jsonlPath)
	locCnt := captureMatchedLocalControls(ws, jsonlPath)

	// 2. Start REAL core.Server (Balanced) AND REAL core.Server (DAITA-Max) using live NEW default donor en.wikipedia.org:443!
	// (Also note: we use en.wikipedia.org:443 as configured in reality.DefaultDonor; if unreachable, fallback to www.microsoft.com:443.)
	activeDonor := reality.DefaultDonor
	activeSNI := "en.wikipedia.org"
	if host, _, serr := net.SplitHostPort(activeDonor); serr == nil && host != "" {
		activeSNI = host
	}
	startRealServer := func(profile string) (*core.Server, int, string, error) {
		port, err := freeTCPPort()
		if err != nil {
			return nil, 0, "", err
		}
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		psk := "dpi-adversary-traces-psk-2026-v72-" + profile
		srv, err := core.StartServer(core.ServerConfig{
			TCPPort:             port,
			PSK:                 psk,
			ServerStaticSeed:    seed,
			IdentityKeyPath:     filepath.Join(outDir, "key_traces_"+profile),
			SNI:                 activeSNI,
			RealityDonor:        activeDonor,
			StealthProfile:      profile,
			AllowPrivateForTest: true,
		})
		if err != nil {
			return nil, 0, "", err
		}
		return srv, port, psk, nil
	}

	srvBal, portBal, pskBal, err := startRealServer(core.StealthBalanced)
	if err != nil {
		return err
	}
	defer srvBal.Close()

	srvMax, portMax, pskMax, err := startRealServer(core.StealthDAITAMax)
	if err != nil {
		return err
	}
	defer srvMax.Close()

	makeClientCfg := func(tapPort int, srv *core.Server, psk string, carrier core.CarrierMode, profile string) core.Config {
		socksPort, _ := freeTCPPort()
		httpPort, _ := freeTCPPort()
		return core.Config{
			Name:            "DPI-Audit-Client",
			ServerHost:      "127.0.0.1",
			TCPPort:         tapPort,
			PSK:             psk,
			ServerStaticPub: srv.ServerStaticPubB64(),
			ServerCertPin:   srv.CertPinB64(),
			SNI:             srv.EffectiveSNI(),
			StealthProfile:  profile,
			Carrier:         carrier,
			SocksAddr:       fmt.Sprintf("127.0.0.1:%d", socksPort),
			HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", httpPort),
		}
	}

	// Helper to run one isolated client session through a dedicated WireTap (clean flow attribution!)
	runEngineFlow := func(srv *core.Server, srvPort int, psk string, label, carrierName, profile, workload string, carrierMode core.CarrierMode, seed int64) error {
		tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", srvPort), jsonlPath, false)
		if err != nil {
			return err
		}
		tap.SetMeta(FlowMeta{
			Label:    label,
			Carrier:  carrierName,
			Profile:  profile,
			Workload: workload,
			SNI:      srv.EffectiveSNI(),
		})
		eng := core.NewClientEngine()
		cfg := makeClientCfg(tap.Port(), srv, psk, carrierMode, profile)
		if err := eng.Start(cfg); err != nil {
			_ = tap.Close()
			return err
		}
		werr := runWorkloadOverTunnel(eng.DialTarget, ws, workload, seed, carrierMode == core.CarrierHuma)
		eng.Stop()
		time.Sleep(120 * time.Millisecond)
		_ = tap.Close()
		return werr
	}

	// Helper to run one isolated H2Connect-over-Helix flow (exact production options from engine.go:576-583!)
	runH2ConnectFlow := func(srv *core.Server, srvPort int, psk, workload string, seed int64) error {
		tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", srvPort), jsonlPath, false)
		if err != nil {
			return err
		}
		tap.SetMeta(FlowMeta{
			Label:    "h2connect",
			Carrier:  "h2connect",
			Profile:  core.StealthBalanced,
			Workload: workload,
			SNI:      srv.EffectiveSNI(),
		})
		rOpts := reality.DialOptions{
			ServerCertPin:   srv.CertPinHex(),
			ServerStaticPub: srv.ServerStaticPub(),
			OSProfile:       reality.OSProfileDesktop,
		}
		hOpts := helix_crypto.Options{
			ServerStaticPub:          srv.ServerStaticPub(),
			RequireExplicitServerKey: true,
			StealthProfile:           core.StealthBalanced,
		}
		mpCfg := conflux.DefaultMultiPathConfig()
		mpCfg.StealthProfile = core.StealthBalanced
		mpCfg.XMUX = conflux.DefaultXMUXConfig()

		sess, err := conflux.NewClientSessionWithConfig(psk, hOpts, mpCfg, func() (io.ReadWriteCloser, string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			st, derr := h2connect.DialRealityWithOptions(ctx, tap.Addr(), srv.EffectiveSNI(), psk, h2connect.DialOptions{
				RealityOpts:       rOpts,
				DisguiseHeaders:   true,
				EnableDataPadding: true,
				HandshakeTimeout:  10 * time.Second,
			})
			if derr != nil {
				return nil, "", derr
			}
			return st, "h2connect", nil
		})
		if err != nil {
			_ = tap.Close()
			return err
		}
		werr := runWorkloadOverTunnel(func(target string) (io.ReadWriteCloser, error) {
			return sess.OpenStreamWithTarget(target)
		}, ws, workload, seed, false)
		_ = sess.Close()
		time.Sleep(120 * time.Millisecond)
		_ = tap.Close()
		return werr
	}

	// Workload schedule for active (non-idle) flows
	type wfJob struct {
		workload string
		reps     int
	}
	helixSchedule := []wfJob{
		{"web_html", 12},
		{"json_api", 10},
		{"bulk_download", 10},
		{"interactive", 10},
		{"tls_in_tls", 6},
	}
	secondarySchedule := []wfJob{
		{"web_html", 10},
		{"json_api", 8},
		{"bulk_download", 8},
		{"interactive", 8},
		{"tls_in_tls", 6},
	}
	humaSchedule := []wfJob{
		{"web_html", 4},
		{"json_api", 4},
		{"bulk_download", 2},
		{"interactive", 4},
		{"tls_in_tls", 2},
	}

	// Capture active workloads sequentially per carrier
	log.Printf("[Traces] Capturing Helix Balanced active workloads...")
	var seedSeq int64 = 100
	for _, job := range helixSchedule {
		for i := 0; i < job.reps; i++ {
			seedSeq++
			if err := runEngineFlow(srvBal, portBal, pskBal, "helix_balanced", "helix_direct", core.StealthBalanced, job.workload, core.CarrierHelix, seedSeq); err != nil {
				log.Printf("  [helix_balanced %s #%d] err: %v", job.workload, i, err)
			}
		}
	}

	log.Printf("[Traces] Capturing Helix DAITA-Max active workloads...")
	for _, job := range helixSchedule {
		for i := 0; i < job.reps; i++ {
			seedSeq++
			if err := runEngineFlow(srvMax, portMax, pskMax, "helix_daita_max", "helix_direct", core.StealthDAITAMax, job.workload, core.CarrierHelix, seedSeq); err != nil {
				log.Printf("  [helix_daita_max %s #%d] err: %v", job.workload, i, err)
			}
		}
	}

	log.Printf("[Traces] Capturing H2Connect (Helix-over-H2) active workloads...")
	for _, job := range secondarySchedule {
		for i := 0; i < job.reps; i++ {
			seedSeq++
			if err := runH2ConnectFlow(srvBal, portBal, pskBal, job.workload, seedSeq); err != nil {
				log.Printf("  [h2connect %s #%d] err: %v", job.workload, i, err)
			}
		}
	}

	log.Printf("[Traces] Capturing AnyTLS v2 active workloads...")
	for _, job := range secondarySchedule {
		for i := 0; i < job.reps; i++ {
			seedSeq++
			if err := runEngineFlow(srvBal, portBal, pskBal, "anytls_v2", "anytls_v2", "anytls_padding_v2", job.workload, core.CarrierAnyTLS, seedSeq); err != nil {
				log.Printf("  [anytls_v2 %s #%d] err: %v", job.workload, i, err)
			}
		}
	}

	log.Printf("[Traces] Capturing NetGuise-Huma v3 active workloads...")
	for _, job := range humaSchedule {
		for i := 0; i < job.reps; i++ {
			seedSeq++
			if err := runEngineFlow(srvBal, portBal, pskBal, "netguise_huma", "netguise_huma", "huma_get_only", job.workload, core.CarrierHuma, seedSeq); err != nil {
				log.Printf("  [netguise_huma %s #%d] err: %v", job.workload, i, err)
			}
		}
	}

	// Capture CarrierAuto startup (shows simultaneous RunSelfProbe + Helix Direct leg!)
	log.Printf("[Traces] Capturing CarrierAuto startup (Self-Probe + Helix leg)...")
	for i := 0; i < 3; i++ {
		seedSeq++
		if err := runEngineFlow(srvBal, portBal, pskBal, "helix_auto_startup", "helix_auto", core.StealthBalanced, "web_html", core.CarrierAuto, seedSeq); err != nil {
			log.Printf("  [helix_auto_startup #%d] err: %v", i, err)
		}
	}

	// Capture ALL 30-second IDLE connections across ALL 5 carriers IN PARALLEL (only 30s wall time!)
	log.Printf("[Traces] Capturing 30-second IDLE connections across ALL 5 carriers concurrently...")
	var idleWG sync.WaitGroup
	launchIdle := func(name string, fn func() error) {
		idleWG.Add(1)
		go func() {
			defer idleWG.Done()
			if err := fn(); err != nil {
				log.Printf("  [idle_30s %s] err: %v", name, err)
			}
		}()
	}
	for i := 0; i < 3; i++ {
		s := int64(5000 + i)
		launchIdle("helix_balanced", func() error {
			return runEngineFlow(srvBal, portBal, pskBal, "helix_balanced", "helix_direct", core.StealthBalanced, "idle_30s", core.CarrierHelix, s)
		})
		launchIdle("helix_daita_max", func() error {
			return runEngineFlow(srvMax, portMax, pskMax, "helix_daita_max", "helix_direct", core.StealthDAITAMax, "idle_30s", core.CarrierHelix, s+10)
		})
		launchIdle("h2connect", func() error {
			return runH2ConnectFlow(srvBal, portBal, pskBal, "idle_30s", s+20)
		})
		launchIdle("anytls_v2", func() error {
			return runEngineFlow(srvBal, portBal, pskBal, "anytls_v2", "anytls_v2", "anytls_padding_v2", "idle_30s", core.CarrierAnyTLS, s+30)
		})
	}
	for i := 0; i < 2; i++ {
		s := int64(5100 + i)
		launchIdle("netguise_huma", func() error {
			return runEngineFlow(srvBal, portBal, pskBal, "netguise_huma", "netguise_huma", "huma_get_only", "idle_30s", core.CarrierHuma, s)
		})
	}
	idleWG.Wait()

	// Write a tiny summary manifest
	manifest := map[string]any{
		"timestamp":             time.Now().Format(time.RFC3339),
		"jsonl_path":            jsonlPath,
		"public_benign_flows":   pubCnt,
		"matched_local_flows":   locCnt,
		"donor":                 "www.microsoft.com:443",
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, "traces_manifest.json"), mb, 0644)
	log.Printf("[Traces] ALL live wire captures complete -> %s", jsonlPath)
	return nil
}

// runRemainingCarrierTraces appends ONLY the remaining flows (AnyTLS remaining + Huma + CarrierAuto + all 5 idle_30s)
// cleanly to wire_traces.jsonl using ForceCloseActive so leaked AnyTLS H2 conns never block teardown!
func runRemainingCarrierTraces(outDir string) error {
	jsonlPath := filepath.Join(outDir, "wire_traces.jsonl")
	ws, err := startWorkloadServers()
	if err != nil {
		return err
	}
	defer ws.Close()

	startRealServer := func(profile string) (*core.Server, int, string, error) {
		port, err := freeTCPPort()
		if err != nil {
			return nil, 0, "", err
		}
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		psk := "dpi-adversary-rem-psk-2026-v72-" + profile
		srv, err := core.StartServer(core.ServerConfig{
			TCPPort:             port,
			PSK:                 psk,
			ServerStaticSeed:    seed,
			IdentityKeyPath:     filepath.Join(outDir, "key_traces_"+profile),
			SNI:                 "www.microsoft.com",
			RealityDonor:        "www.microsoft.com:443",
			StealthProfile:      profile,
			AllowPrivateForTest: true,
		})
		if err != nil {
			return nil, 0, "", err
		}
		return srv, port, psk, nil
	}

	srvBal, portBal, pskBal, err := startRealServer(core.StealthBalanced)
	if err != nil {
		return err
	}
	defer srvBal.Close()

	srvMax, portMax, pskMax, err := startRealServer(core.StealthDAITAMax)
	if err != nil {
		return err
	}
	defer srvMax.Close()

	makeClientCfg := func(tapPort int, srv *core.Server, psk string, carrier core.CarrierMode, profile string) core.Config {
		socksPort, _ := freeTCPPort()
		httpPort, _ := freeTCPPort()
		return core.Config{
			Name:            "DPI-Audit-Client",
			ServerHost:      "127.0.0.1",
			TCPPort:         tapPort,
			PSK:             psk,
			ServerStaticPub: srv.ServerStaticPubB64(),
			ServerCertPin:   srv.CertPinB64(),
			SNI:             srv.EffectiveSNI(),
			StealthProfile:  profile,
			Carrier:         carrier,
			SocksAddr:       fmt.Sprintf("127.0.0.1:%d", socksPort),
			HTTPAddr:        fmt.Sprintf("127.0.0.1:%d", httpPort),
		}
	}

	runEngineFlow := func(srv *core.Server, srvPort int, psk string, label, carrierName, profile, workload string, carrierMode core.CarrierMode, seed int64) error {
		tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", srvPort), jsonlPath, false)
		if err != nil {
			return err
		}
		tap.SetMeta(FlowMeta{
			Label:    label,
			Carrier:  carrierName,
			Profile:  profile,
			Workload: workload,
			SNI:      srv.EffectiveSNI(),
		})
		eng := core.NewClientEngine()
		cfg := makeClientCfg(tap.Port(), srv, psk, carrierMode, profile)
		if err := eng.Start(cfg); err != nil {
			_ = tap.Close()
			return err
		}
		werr := runWorkloadOverTunnel(eng.DialTarget, ws, workload, seed, carrierMode == core.CarrierHuma)
		eng.Stop()
		time.Sleep(150 * time.Millisecond)
		_ = tap.Close() // ForceCloseActive ensures leaked AnyTLS H2 conns never hang 30s!
		return werr
	}

	runH2ConnectFlow := func(srv *core.Server, srvPort int, psk, workload string, seed int64) error {
		tap, err := NewWireTap(fmt.Sprintf("127.0.0.1:%d", srvPort), jsonlPath, false)
		if err != nil {
			return err
		}
		tap.SetMeta(FlowMeta{
			Label:    "h2connect",
			Carrier:  "h2connect",
			Profile:  core.StealthBalanced,
			Workload: workload,
			SNI:      srv.EffectiveSNI(),
		})
		rOpts := reality.DialOptions{
			ServerCertPin:   srv.CertPinHex(),
			ServerStaticPub: srv.ServerStaticPub(),
			OSProfile:       reality.OSProfileDesktop,
		}
		hOpts := helix_crypto.Options{
			ServerStaticPub:          srv.ServerStaticPub(),
			RequireExplicitServerKey: true,
			StealthProfile:           core.StealthBalanced,
		}
		mpCfg := conflux.DefaultMultiPathConfig()
		mpCfg.StealthProfile = core.StealthBalanced
		mpCfg.XMUX = conflux.DefaultXMUXConfig()

		sess, err := conflux.NewClientSessionWithConfig(psk, hOpts, mpCfg, func() (io.ReadWriteCloser, string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			st, derr := h2connect.DialRealityWithOptions(ctx, tap.Addr(), srv.EffectiveSNI(), psk, h2connect.DialOptions{
				RealityOpts:       rOpts,
				DisguiseHeaders:   true,
				EnableDataPadding: true,
				HandshakeTimeout:  10 * time.Second,
			})
			if derr != nil {
				return nil, "", derr
			}
			return st, "h2connect", nil
		})
		if err != nil {
			_ = tap.Close()
			return err
		}
		werr := runWorkloadOverTunnel(func(target string) (io.ReadWriteCloser, error) {
			return sess.OpenStreamWithTarget(target)
		}, ws, workload, seed, false)
		_ = sess.Close()
		time.Sleep(150 * time.Millisecond)
		_ = tap.Close()
		return werr
	}

	var seedSeq int64 = 7000
	log.Printf("[Remaining] Capturing remaining AnyTLS v2 flows (3 interactive + 6 tls_in_tls)...")
	for i := 0; i < 3; i++ {
		seedSeq++
		if err := runEngineFlow(srvBal, portBal, pskBal, "anytls_v2", "anytls_v2", "anytls_padding_v2", "interactive", core.CarrierAnyTLS, seedSeq); err != nil {
			log.Printf("  [anytls interactive #%d] err: %v", i, err)
		}
	}
	for i := 0; i < 6; i++ {
		seedSeq++
		if err := runEngineFlow(srvBal, portBal, pskBal, "anytls_v2", "anytls_v2", "anytls_padding_v2", "tls_in_tls", core.CarrierAnyTLS, seedSeq); err != nil {
			log.Printf("  [anytls tls_in_tls #%d] err: %v", i, err)
		}
	}

	log.Printf("[Remaining] Capturing NetGuise-Huma v3 active workloads...")
	for _, job := range []struct {
		wl   string
		reps int
	}{{"web_html", 3}, {"json_api", 3}, {"bulk_download", 2}, {"interactive", 3}, {"tls_in_tls", 2}} {
		for i := 0; i < job.reps; i++ {
			seedSeq++
			if err := runEngineFlow(srvBal, portBal, pskBal, "netguise_huma", "netguise_huma", "huma_get_only", job.wl, core.CarrierHuma, seedSeq); err != nil {
				log.Printf("  [huma %s #%d] err: %v", job.wl, i, err)
			}
		}
	}

	log.Printf("[Remaining] Capturing CarrierAuto startup (Self-Probe + Helix Direct)...")
	for i := 0; i < 3; i++ {
		seedSeq++
		if err := runEngineFlow(srvBal, portBal, pskBal, "helix_auto_startup", "helix_auto", core.StealthBalanced, "web_html", core.CarrierAuto, seedSeq); err != nil {
			log.Printf("  [auto #%d] err: %v", i, err)
		}
	}

	log.Printf("[Remaining] Capturing 30-second IDLE connections across ALL 5 carriers concurrently...")
	var idleWG sync.WaitGroup
	launchIdle := func(name string, fn func() error) {
		idleWG.Add(1)
		go func() {
			defer idleWG.Done()
			if err := fn(); err != nil {
				log.Printf("  [idle_30s %s] err: %v", name, err)
			}
		}()
	}
	for i := 0; i < 3; i++ {
		s := int64(8000 + i)
		launchIdle("helix_balanced", func() error {
			return runEngineFlow(srvBal, portBal, pskBal, "helix_balanced", "helix_direct", core.StealthBalanced, "idle_30s", core.CarrierHelix, s)
		})
		launchIdle("helix_daita_max", func() error {
			return runEngineFlow(srvMax, portMax, pskMax, "helix_daita_max", "helix_direct", core.StealthDAITAMax, "idle_30s", core.CarrierHelix, s+10)
		})
		launchIdle("h2connect", func() error {
			return runH2ConnectFlow(srvBal, portBal, pskBal, "idle_30s", s+20)
		})
		launchIdle("anytls_v2", func() error {
			return runEngineFlow(srvBal, portBal, pskBal, "anytls_v2", "anytls_v2", "anytls_padding_v2", "idle_30s", core.CarrierAnyTLS, s+30)
		})
	}
	for i := 0; i < 2; i++ {
		s := int64(8100 + i)
		launchIdle("netguise_huma", func() error {
			return runEngineFlow(srvBal, portBal, pskBal, "netguise_huma", "netguise_huma", "huma_get_only", "idle_30s", core.CarrierHuma, s)
		})
	}
	idleWG.Wait()
	log.Printf("[Remaining] ALL remaining live captures appended cleanly to %s!", jsonlPath)
	return nil
}
