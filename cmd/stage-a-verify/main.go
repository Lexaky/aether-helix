package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"proto-lab/pkg/aether/obscura_rtp"
	"proto-lab/pkg/common"
	"proto-lab/pkg/fep"
)

func main() {
	mode := flag.String("mode", "client", "server or client")
	host := flag.String("host", "2.26.137.58", "Server IP")
	port := flag.Int("port", 14480, "TCP/UDP port")
	flows := flag.Int("flows", 12, "Calls per class (benign vs obscura-rtp)")
	out := flag.String("out", "stage_a_meta.json", "Output metadata JSON")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	if *mode == "server" {
		cert, err := common.GenerateSelfSignedCert("cdn.example.net")
		if err != nil {
			log.Fatalf("cert: %v", err)
		}
		srv, err := obscura_rtp.NewServer(*host, *port, fep.DefaultPSK, obscura_rtp.DefaultProfile, func(st *obscura_rtp.Stream) {
			common.HandleTunnelStream(st)
		})
		if err != nil {
			log.Fatalf("obscura_rtp server: %v", err)
		}
		ln, err := tls.Listen("tcp", fmt.Sprintf(":%d", *port), &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			log.Fatalf("tls listen: %v", err)
		}
		go func() { _ = (&http.Server{Handler: srv}).Serve(ln) }()
		log.Printf("[OK] Stage A Obscura-RTP server ready on :%d/tcp+udp (ZERO SCTP!)", *port)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		return
	}

	// CLIENT MODE:
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	targets := []struct{ h string; d int }{
		{"example.com", 0}, {"github.com", 0}, {"example.com", 90}, {"www.wikipedia.org", 120},
	}
	meta := map[string]any{"flows_per_class": *flows}

	// 1. Capture N REAL Benign VBR WebRTC Video Calls (ZERO tunnel!)
	log.Printf("=== [Stage A 1/3] Benign 720p30 VBR WebRTC Calls (%d calls on :%d) ===", *flows, *port)
	bOK := 0
	for i := 0; i < *flows; i++ {
		sess, err := obscura_rtp.Dial(fmt.Sprintf("https://%s:%d/rtc/benign", *host, *port), fep.DefaultPSK, true, obscura_rtp.DefaultProfile)
		if err != nil {
			log.Printf("  benign #%d err: %v", i, err)
			continue
		}
		// Match natural call snippet duration (~2.8-3.6s)
		time.Sleep(time.Duration(2800+rng.Intn(800)) * time.Millisecond)
		_ = sess.Close()
		bOK++
		time.Sleep(250 * time.Millisecond)
	}
	meta["benign_ok"] = bOK

	time.Sleep(1500 * time.Millisecond)
	meta["obscura_start_unix"] = float64(time.Now().UnixNano()) / 1e9

	// 2. Capture N Obscura-RTP Calls carrying REAL inner TLS 1.3 (example.com, github.com, +90ms, +120ms)!
	log.Printf("=== [Stage A 2/3] Obscura-RTP In-Band SRTP Tunnel Calls (%d calls on :%d) ===", *flows, *port)
	oOK := 0
	for i := 0; i < *flows; i++ {
		sess, err := obscura_rtp.Dial(fmt.Sprintf("https://%s:%d/rtc/obscura", *host, *port), fep.DefaultPSK, false, obscura_rtp.DefaultProfile)
		if err != nil {
			log.Printf("  obscura-rtp #%d dial err: %v", i, err)
			continue
		}
		t0 := time.Now()
		st, err := sess.OpenStream()
		if err == nil {
			tgt := targets[i%len(targets)]
			dur, rerr := runInnerTLS(st, tgt.d, tgt.h)
			_ = st.Close()
			if rerr == nil {
				oOK++
				log.Printf("  obscura-rtp #%d OK (%.0fms, %s+%dms, pktsTx=%d retx=%d)",
					i, dur, tgt.h, tgt.d, sess.PktsTxTotal.Load(), sess.PktsRetx.Load())
			} else {
				log.Printf("  obscura-rtp #%d innerTLS FAIL: %v", i, rerr)
			}
		}
		rem := time.Duration(2800+rng.Intn(800))*time.Millisecond - time.Since(t0)
		if rem > 0 {
			time.Sleep(rem)
		}
		_ = sess.Close()
		time.Sleep(250 * time.Millisecond)
	}
	meta["obscura_ok"] = oOK

	time.Sleep(1500 * time.Millisecond)
	meta["bench_start_unix"] = float64(time.Now().UnixNano()) / 1e9

	// 3. Throughput & 5% UDP Loss ARQ Resilience Benchmark!
	log.Println("=== [Stage A 3/3] Bulk Goodput (0% loss vs 5% UDP loss ARQ) ===")
	cleanKB := benchBulk(*host, *port, 0.0, 256*1024)
	loss5KB := benchBulk(*host, *port, 0.05, 256*1024)
	log.Printf("  Obscura-RTP Bulk 256KB -> Clean: %.1f KB/s | 5%% UDP Loss (SACK ARQ): %.1f KB/s", cleanKB, loss5KB)
	meta["bulk_clean_kbps"] = cleanKB
	meta["bulk_5pct_loss_kbps"] = loss5KB

	b, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(*out, b, 0644)
	log.Printf("=== STAGE A COMPLETE. Saved %s ===", *out)
}

func runInnerTLS(st *obscura_rtp.Stream, delayMs int, host string) (float64, error) {
	t0 := time.Now()
	if delayMs > 0 {
		if err := common.WriteProxyHeader(st, common.ModeDelayDial, fmt.Sprintf("%d|%s:443", delayMs, host)); err != nil {
			return 0, err
		}
	} else {
		if err := common.WriteProxyHeader(st, common.ModeDialTCP, host+":443"); err != nil {
			return 0, err
		}
	}
	tc := tls.Client(st, &tls.Config{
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

func benchBulk(host string, port int, dropRate float64, total int64) float64 {
	prof := obscura_rtp.DefaultProfile
	prof.SimDropRate = dropRate
	sess, err := obscura_rtp.Dial(fmt.Sprintf("https://%s:%d/rtc/obscura", host, port), fep.DefaultPSK, false, prof)
	if err != nil {
		log.Printf("bulk dial err: %v", err)
		return 0
	}
	defer sess.Close()
	st, err := sess.OpenStream()
	if err != nil {
		return 0
	}
	defer st.Close()
	t0 := time.Now()
	_ = common.WriteProxyHeader(st, common.ModeBulkDown, fmt.Sprintf("%d", total))
	n, _ := io.Copy(io.Discard, st)
	secs := time.Since(t0).Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	log.Printf("  [drop=%.0f%%] rx=%d KB in %.2fs (retx=%d, dropped=%d)",
		dropRate*100, n/1024, secs, sess.PktsRetx.Load(), sess.PktsDropped.Load())
	return (float64(n) / 1024.0) / secs
}
