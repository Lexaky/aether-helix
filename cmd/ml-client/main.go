package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/common"
	"proto-lab/pkg/fep"
	"proto-lab/pkg/maybenot"
	"proto-lab/pkg/ml_evasion"
	"proto-lab/pkg/tlsgrpc"
)

type rwc struct{ io.ReadWriteCloser }
func (r *rwc) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (r *rwc) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (r *rwc) SetDeadline(t time.Time) error      { return nil }
func (r *rwc) SetReadDeadline(t time.Time) error  { return nil }
func (r *rwc) SetWriteDeadline(t time.Time) error { return nil }

func runInnerTLS(stream io.ReadWriteCloser, delayMs int, host string) (float64, error) {
	t0 := time.Now()
	if delayMs > 0 {
		if err := common.WriteProxyHeader(stream, common.ModeDelayDial, fmt.Sprintf("%d|%s:443", delayMs, host)); err != nil {
			return 0, err
		}
	} else {
		if err := common.WriteProxyHeader(stream, common.ModeDialTCP, host+":443"); err != nil {
			return 0, err
		}
	}
	tc := tls.Client(&rwc{stream}, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	if err := tc.Handshake(); err != nil {
		return 0, err
	}
	_, _ = fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	br := bufio.NewReader(tc)
	if _, err := br.ReadString('\n'); err != nil {
		return 0, err
	}
	_, _ = io.CopyN(io.Discard, br, 16384)
	_ = tc.Close()
	return float64(time.Since(t0).Milliseconds()), nil
}

func main() {
	host := flag.String("host", "2.26.137.58", "Lab server IP")
	n := flag.Int("flows", 10, "Flows per prototype (10 = 20-sample 5-fold CV)")
	outMeta := flag.String("out", "ml_v2_meta.json", "Output metadata JSON")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	ctx := context.Background()
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))

	targets := []struct{ h string; d int }{
		{"example.com", 0}, {"github.com", 0}, {"example.com", 90}, {"www.wikipedia.org", 120},
	}

	meta := map[string]any{"flows_per_proto": *n}

	// 1. Benign Cover HTTPS/HTTP2 Control (:14470) — realistic varied 5-9 asset browsing sessions with standard Cookie header!
	log.Printf("=== [1/5] Benign Cover HTTPS/HTTP2 (%d sessions on :14470) ===", *n)
	for s := 0; s < *n; s++ {
		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				return tlsgrpc.DialUTLS(ctx, *host+":14470", "cdn.example.net")
			},
		}
		cli := &http.Client{Transport: tr, Timeout: 12 * time.Second}
		// Realistic session length 5..8 assets (matching normal multi-resource page load + XHR refresh)
		nReq := 5 + rng.Intn(4)
		for k := 0; k < nReq; k++ {
			asset := ml_evasion.TargetCoverAssets[k%len(ml_evasion.TargetCoverAssets)]
			req, _ := http.NewRequest(http.MethodGet, "https://cdn.example.net"+asset.Path, nil)
			// Normal web sites carry session/analytics cookies (~120-550 bytes)
			cookiePad := make([]byte, 120+rng.Intn(420))
			for j := range cookiePad {
				cookiePad[j] = 'a' + byte((j+k+s)%26)
			}
			req.Header.Set("Cookie", "session_ctx="+string(cookiePad))
			resp, err := cli.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			time.Sleep(time.Duration(35+rng.Intn(20)) * time.Millisecond)
		}
		tr.CloseIdleConnections()
		time.Sleep(150 * time.Millisecond)
	}

	// 2. Prototype M1: NetGuise-Huma GET-only Cover-Matched Deferred HTTPS (:14471)
	log.Printf("=== [2/5] NetGuise-Huma (%d flows on :14471) ===", *n)
	m1OK := 0
	for i := 0; i < *n; i++ {
		st := ml_evasion.DialNetGuiseHuma(*host+":14471", "cdn.example.net", fep.DefaultPSK)
		tgt := targets[i%len(targets)]
		dur, err := runInnerTLS(st, tgt.d, tgt.h)
		_ = st.Close()
		if err == nil {
			m1OK++
			log.Printf("  netguise-huma #%d OK (%.0fms, %s+%dms)", i, dur, tgt.h, tgt.d)
		} else {
			log.Printf("  netguise-huma #%d FAIL: %v", i, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	meta["netguise_huma_ok"] = m1OK

	// 3. Prototype M3: Ephemeral Cover-Matched Maybenot (PoPETs 2026) (:14472)
	log.Printf("=== [3/5] Ephemeral Cover-Matched Maybenot (%d flows on :14472) ===", *n)
	m3OK := 0
	for i := 0; i < *n; i++ {
		base, err := tlsgrpc.DialStream(ctx, *host+":14472", "cdn.example.net", maybenot.ProfileOff)
		if err != nil {
			log.Printf("  maybenot-ephemeral #%d dial err: %v", i, err)
			continue
		}
		ep := ml_evasion.NewEphemeralMaybenot(base, false)
		tgt := targets[i%len(targets)]
		dur, err := runInnerTLS(ep, tgt.d, tgt.h)
		_ = ep.Close()
		if err == nil {
			m3OK++
			log.Printf("  maybenot-ephemeral #%d OK (%.0fms, %s+%dms)", i, dur, tgt.h, tgt.d)
		} else {
			log.Printf("  maybenot-ephemeral #%d FAIL: %v", i, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	meta["maybenot_ephemeral_ok"] = m3OK

	// 4. Unshaped TLS+gRPC Control (:14473)
	log.Printf("=== [4/5] Unshaped tls-grpc Control (%d flows on :14473) ===", *n)
	ctrlOK := 0
	for i := 0; i < *n; i++ {
		st, err := tlsgrpc.DialStream(ctx, *host+":14473", "cdn.example.net", maybenot.ProfileOff)
		if err != nil {
			log.Printf("  tls-grpc-control #%d dial err: %v", i, err)
			continue
		}
		tgt := targets[i%len(targets)]
		dur, err := runInnerTLS(st, tgt.d, tgt.h)
		_ = st.Close()
		if err == nil {
			ctrlOK++
			log.Printf("  tls-grpc-control #%d OK (%.0fms, %s+%dms)", i, dur, tgt.h, tgt.d)
		}
		time.Sleep(150 * time.Millisecond)
	}
	meta["tls_grpc_control_ok"] = ctrlOK

	// 5a. Benign VBR WebRTC Video Calls (:14474 /rtc/benign — ZERO tunnel traffic!)
	log.Printf("=== [5a/5] Benign VBR WebRTC Video Calls (%d calls on :14474) ===", *n)
	bRtcOK := 0
	for i := 0; i < *n; i++ {
		cli, err := ml_evasion.DialObscuraV2(fmt.Sprintf("https://%s:14474/rtc/benign", *host))
		if err != nil {
			log.Printf("  benign-webrtc #%d err: %v", i, err)
			continue
		}
		// Realistic short video call snippet matching duration of Obscura v2 flow (2.2 - 3.6s)
		time.Sleep(time.Duration(2200+rng.Intn(1400)) * time.Millisecond)
		_ = cli.Close()
		bRtcOK++
		time.Sleep(250 * time.Millisecond)
	}
	meta["benign_webrtc_ok"] = bRtcOK

	// Record exact Unix timestamp boundary separating benign-webrtc from obscura-v2 on :14474/udp!
	time.Sleep(1500 * time.Millisecond)
	meta["obscura_v2_start_unix"] = float64(time.Now().UnixNano()) / 1e9

	// 5b. Prototype M2: Obscura v2 (Bitrate-Compensated VBR WebRTC carrying REAL inner TLS 1.3!)
	log.Printf("=== [5b/5] Obscura v2 Bitrate-Compensated WebRTC (%d calls on :14474) ===", *n)
	m2OK := 0
	for i := 0; i < *n; i++ {
		cli, err := ml_evasion.DialObscuraV2(fmt.Sprintf("https://%s:14474/rtc/obscura2", *host))
		if err != nil {
			log.Printf("  obscura-v2 #%d dial err: %v", i, err)
			continue
		}
		t0 := time.Now()
		st, err := cli.OpenStream("tunnel")
		if err == nil {
			tgt := targets[i%len(targets)]
			dur, rerr := runInnerTLS(st, tgt.d, tgt.h)
			_ = st.Close()
			if rerr == nil {
				m2OK++
				log.Printf("  obscura-v2 #%d OK (%.0fms, %s+%dms)", i, dur, tgt.h, tgt.d)
			}
		}
		// Keep call open to match benign call window (~2.5s total)
		rem := time.Duration(2400+rng.Intn(800))*time.Millisecond - time.Since(t0)
		if rem > 0 {
			time.Sleep(rem)
		}
		_ = cli.Close()
		time.Sleep(250 * time.Millisecond)
	}
	meta["obscura_v2_ok"] = m2OK

	b, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(*outMeta, b, 0644)
	log.Printf("=== ML-EVASION V2 SUITE COMPLETE. Saved %s ===", *outMeta)
}
