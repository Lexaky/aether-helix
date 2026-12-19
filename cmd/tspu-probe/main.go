package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
)

// Comprehensive Live TSPU Anatomy & IEEE S&P 2025 TLO Evasion Probe.
// Runs:
//  Part 1: Direct probes against instagram.com (TCP, HTTP, Classic TLS, PQ TLS, QUIC, and 5 IEEE S&P 2025 TLO techniques!)
//  Part 2: Two-sided probes against controlled server 2.26.137.58:
//    2A: 3-Strike Stateful Blackhole factorial isolation (size 517B vs 1380B vs 1520B non-PQ vs 1725B PQ; port 443 vs high port; SNI ya.ru vs cdn.example.net; scope test)
//    2B: Synthetic censored SNI (instagram.com) + TLO evasion on 2.26.137.58:443 & QUIC :443/udp & HTTP :14461
//    2C: 16KB Cutoff & Protocol Signatures (Raw Random 64KB, UPGen USENIX'25 64KB, WireGuard vs AmneziaWG UDP, OpenVPN TCP/UDP, TLS ECH extension 0xfe0d)

type TestEntry struct {
	Suite     string `json:"suite"`
	Name      string `json:"name"`
	Target    string `json:"target"`
	Passed    int    `json:"passed"`
	Total     int    `json:"total"`
	Details   []string `json:"details"`
}

// buildRawClientHello builds an RFC-valid TLS 1.3 ClientHello handshake message (without the 5-byte TLS record header).
// Supports:
//   - sni (empty = omit SNI)
//   - preSNIPadLen (RFC 7685 Padding extension placed BEFORE SNI, IEEE S&P 2025 TLO!)
//   - postSNIPadLen (RFC 7685 Padding extension placed AFTER SNI, to test pure size/2-segment without PQ!)
//   - includeECH (injects RFC 9xxx ECH extension 0xfe0d)
func buildRawClientHello(sni string, preSNIPadLen, postSNIPadLen int, includeECH bool) []byte {
	var exts bytes.Buffer
	writeExt := func(typ uint16, body []byte) {
		_ = binary.Write(&exts, binary.BigEndian, typ)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(body)))
		exts.Write(body)
	}

	// Pre-SNI padding (TLO: pushes SNI past fixed DPI inspection offsets!)
	if preSNIPadLen > 0 {
		writeExt(0x0015, make([]byte, preSNIPadLen))
	}

	// SNI extension (0x0000)
	if sni != "" {
		var sniBuf bytes.Buffer
		_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sni)+3))
		sniBuf.WriteByte(0x00) // host_name
		_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sni)))
		sniBuf.WriteString(sni)
		writeExt(0x0000, sniBuf.Bytes())
	}

	// Supported Versions (TLS 1.3 + 1.2)
	writeExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	// Supported Groups (X25519, secp256r1)
	writeExt(0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	// Signature Algorithms
	writeExt(0x000d, []byte{0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01})
	// Key Share (X25519 32B)
	pub := make([]byte, 32)
	_, _ = rand.Read(pub)
	var ks bytes.Buffer
	_ = binary.Write(&ks, binary.BigEndian, uint16(36))
	_ = binary.Write(&ks, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&ks, binary.BigEndian, uint16(32))
	ks.Write(pub)
	writeExt(0x0033, ks.Bytes())
	// ALPN http/1.1 (protocol_name_list length = 1 + len("http/1.1") = 9 = 0x0009; fixed F1 off-by-one!)
	writeExt(0x0010, []byte{0x00, 0x09, 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	// ECH (0xfe0d) grease/outer indicator
	if includeECH {
		ech := make([]byte, 180)
		ech[0] = 0x00 // outer
		ech[1] = 0x00; ech[2] = 0x01 // KDF/AEAD
		ech[3] = 0x00; ech[4] = 0x01
		ech[5] = 0x42 // config_id
		ech[6] = 0x00; ech[7] = 0x20 // enc len 32
		_, _ = rand.Read(ech[8:])
		writeExt(0xfe0d, ech)
	}

	// Post-SNI padding (tests pure ClientHello size / 2-segment split without PQ ML-KEM!)
	if postSNIPadLen > 0 {
		writeExt(0x0015, make([]byte, postSNIPadLen))
	}

	// Handshake body
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body.Write(rnd)
	body.WriteByte(32) // session_id len
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body.Write(sid)
	// Cipher suites (TLS 1.3 + 1.2)
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b, 0xcca9, 0xcca8}
	_ = binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, cs := range ciphers {
		_ = binary.Write(&body, binary.BigEndian, cs)
	}
	body.Write([]byte{0x01, 0x00}) // compression null
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	// Handshake header [0x01][3B len]
	hs := make([]byte, 4+body.Len())
	hs[0] = 0x01
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())
	return hs
}

// wrapTLSRecords wraps a raw ClientHello handshake message into 1 or more RFC-valid TLS Handshake records!
// recordLegacyVer is e.g. 0x0301 (TLS 1.0) or 0x0300 (SSL 3.0 TLO!).
// splitOffsets are byte offsets inside `hs` where to start a new TLS record.
func wrapTLSRecords(hs []byte, recordLegacyVer uint16, splitOffsets []int) [][]byte {
	var records [][]byte
	prev := 0
	for _, off := range splitOffsets {
		if off > prev && off < len(hs) {
			records = append(records, makeRecord(recordLegacyVer, hs[prev:off]))
			prev = off
		}
	}
	if prev < len(hs) {
		records = append(records, makeRecord(recordLegacyVer, hs[prev:]))
	}
	return records
}

func makeRecord(ver uint16, frag []byte) []byte {
	rec := make([]byte, 5+len(frag))
	rec[0] = 0x16
	binary.BigEndian.PutUint16(rec[1:3], ver)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(frag)))
	copy(rec[5:], frag)
	return rec
}

// probeRawClientHello sends crafted TLS record(s) with optional TCP-level write splitting and checks
// whether a genuine TLS ServerHello (0x16 0x03 0x03 ... 0x02) returns!
func probeRawClientHello(addr string, records [][]byte, tcpSplitWrites bool, splitDelay time.Duration) (ok bool, detail string) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		return false, fmt.Sprintf("tcp_dial_err(%dms): %v", time.Since(t0).Milliseconds(), err)
	}
	defer c.Close()
	if tc, isTCP := c.(*net.TCPConn); isTCP {
		_ = tc.SetNoDelay(true)
	}
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))

	if tcpSplitWrites {
		for i, rec := range records {
			if _, err := c.Write(rec); err != nil {
				return false, fmt.Sprintf("write_err(part=%d): %v", i, err)
			}
			if i < len(records)-1 && splitDelay > 0 {
				time.Sleep(splitDelay)
			}
		}
	} else {
		var joined bytes.Buffer
		for _, rec := range records {
			joined.Write(rec)
		}
		if _, err := c.Write(joined.Bytes()); err != nil {
			return false, fmt.Sprintf("write_err: %v", err)
		}
	}

	resp := make([]byte, 256)
	n, err := c.Read(resp)
	dur := time.Since(t0).Milliseconds()
	if n >= 6 && resp[0] == 0x16 && resp[5] == 0x02 {
		return true, fmt.Sprintf("ServerHello_OK(%dB, %dms)", n, dur)
	}
	if n > 0 {
		return false, fmt.Sprintf("non_ServerHello(%dB, hex=%x, %dms)", n, resp[:min(n, 10)], dur)
	}
	if ne, isNet := err.(net.Error); isNet && ne.Timeout() {
		return false, fmt.Sprintf("SILENT_DROP_TIMEOUT(%dms)", dur)
	}
	if strings.Contains(strings.ToLower(fmt.Sprint(err)), "reset") {
		return false, fmt.Sprintf("TCP_RST_INJECTED(%dms)", dur)
	}
	return false, fmt.Sprintf("EOF_OR_ERR(%dms): %v", dur, err)
}

func probeUTLS(addr, sni string, id utls.ClientHelloID) (bool, string) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		return false, fmt.Sprintf("tcp_err(%dms): %v", time.Since(t0).Milliseconds(), err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	uc := utls.UClient(c, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	}, id)
	err = uc.Handshake()
	dur := time.Since(t0).Milliseconds()
	if err == nil {
		return true, fmt.Sprintf("TLS_OK(%dms)", dur)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false, fmt.Sprintf("SILENT_DROP_TIMEOUT(%dms)", dur)
	}
	if strings.Contains(strings.ToLower(err.Error()), "reset") {
		return false, fmt.Sprintf("TCP_RST(%dms)", dur)
	}
	return false, fmt.Sprintf("FAIL(%dms): %v", dur, err)
}

func probeQUIC(addr, sni string) (bool, string) {
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, addr, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}, &quic.Config{HandshakeIdleTimeout: 3500 * time.Millisecond})
	dur := time.Since(t0).Milliseconds()
	if err != nil {
		return false, fmt.Sprintf("QUIC_FAIL(%dms): %v", dur, err)
	}
	_ = qc.CloseWithError(0, "ok")
	return true, fmt.Sprintf("QUIC_OK(%dms)", dur)
}

func probePlainHTTP(addr, hostHdr string) (bool, string) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		return false, fmt.Sprintf("tcp_err: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", hostHdr)
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	dur := time.Since(t0).Milliseconds()
	if n > 0 {
		firstLine := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
		return true, fmt.Sprintf("HTTP_RESP(%dB, %dms): %q", n, dur, firstLine)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false, fmt.Sprintf("SILENT_DROP_TIMEOUT(%dms)", dur)
	}
	return false, fmt.Sprintf("ERR(%dms): %v", dur, err)
}

// probe64KCutoff tests whether TSPU drops a stream at ~16KB (16,384 bytes) or passes full 64KB!
func probe64KCutoff(addr string, mode string) (bool, string) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		return false, fmt.Sprintf("tcp_err: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	chunk := make([]byte, 1024)
	resp := make([]byte, 1024)
	sentTotal := 0
	for i := 0; i < 64; i++ {
		if mode == "raw-random" {
			_, _ = rand.Read(chunk)
		} else if mode == "upgen" {
			// UPGen (USENIX'25): structured benign-looking unknown protocol header + deterministic framing
			// [4B ASCII tag "SYNC"][2B ver 0x0001][2B seq][2B len][printable+structured payload]
			copy(chunk[0:4], "SYNC")
			binary.BigEndian.PutUint16(chunk[4:6], 0x0102)
			binary.BigEndian.PutUint16(chunk[6:8], uint16(i))
			binary.BigEndian.PutUint16(chunk[8:10], 1014)
			const tbl = "0123456789ABCDEFabcdef-_.:/="
			for j := 10; j < 1024; j++ {
				if j < 42 {
					chunk[j] = tbl[(i*17+j)%len(tbl)] // >20 contiguous printable ASCII
				} else {
					chunk[j] = byte((i*31 + j*13) & 0x7f)
				}
			}
		} else if mode == "openvpn-tcp" {
			// OpenVPN TCP P_CONTROL_HARD_RESET_CLIENT_V2 signature: [2B len][0x38 = opcode 7<<3 | key_id 0][8B session_id]...
			binary.BigEndian.PutUint16(chunk[0:2], 1022)
			chunk[2] = 0x38
			_, _ = rand.Read(chunk[3:])
		}
		if _, err := c.Write(chunk); err != nil {
			return false, fmt.Sprintf("CUTOFF_WRITE at %d KB (%dms): %v", sentTotal/1024, time.Since(t0).Milliseconds(), err)
		}
		if _, err := io.ReadFull(c, resp); err != nil {
			return false, fmt.Sprintf("CUTOFF_READ at %d KB (%dms): %v", sentTotal/1024, time.Since(t0).Milliseconds(), err)
		}
		sentTotal += 1024
	}
	return true, fmt.Sprintf("FULL_64KB_OK(%dms)", time.Since(t0).Milliseconds())
}

func probeUDPSignature(addr string, payload []byte) (bool, string) {
	t0 := time.Now()
	c, err := net.DialTimeout("udp4", addr, 3*time.Second)
	if err != nil {
		return false, err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(payload)
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	dur := time.Since(t0).Milliseconds()
	if err != nil {
		return false, fmt.Sprintf("UDP_DROPPED(%dms): %v", dur, err)
	}
	return true, fmt.Sprintf("UDP_OK(%dB, %dms)", n, dur)
}

func runRepeated(suite, name, target string, n int, fn func(i int) (bool, string)) TestEntry {
	te := TestEntry{Suite: suite, Name: name, Target: target, Total: n}
	for i := 0; i < n; i++ {
		ok, det := fn(i)
		if ok {
			te.Passed++
		}
		te.Details = append(te.Details, fmt.Sprintf("#%d:%v(%s)", i, ok, det))
		time.Sleep(150 * time.Millisecond)
	}
	log.Printf("[%s] %-36s => %d/%d | %s", suite, name, te.Passed, te.Total, strings.Join(te.Details, " ; "))
	return te
}

func main() {
	srv := flag.String("server", "2.26.137.58", "Controlled server IP")
	outPath := flag.String("out", "tspu_anatomy.json", "Output JSON path")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	var all []TestEntry
	add := func(e TestEntry) { all = append(all, e) }

	// =========================================================================
	// PART 1: DIRECT PROBES AGAINST REAL CENSORED SITE (instagram.com)
	// =========================================================================
	log.Println("=== PART 1: DIRECT TSPU PROBING ON instagram.com ===")
	igIPs, err := net.LookupHost("instagram.com")
	log.Printf("Resolved instagram.com -> %v (err=%v)", igIPs, err)
	igAddr443 := "instagram.com:443"
	igAddr80 := "instagram.com:80"
	if len(igIPs) > 0 {
		for _, ip := range igIPs {
			if strings.Contains(ip, ".") {
				igAddr443 = ip + ":443"
				igAddr80 = ip + ":80"
				break
			}
		}
	}

	// 1.1 Plain TCP SYN to instagram.com:443 (tests IP vs DPI blocking!)
	add(runRepeated("1-DIRECT-IG", "tcp_syn_only", igAddr443, 2, func(i int) (bool, string) {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", igAddr443, 3*time.Second)
		if err != nil {
			return false, fmt.Sprintf("TCP_BLOCKED(%dms): %v", time.Since(t0).Milliseconds(), err)
		}
		_ = c.Close()
		return true, fmt.Sprintf("TCP_SYNACK_OK(%dms)", time.Since(t0).Milliseconds())
	}))

	// 1.2 Benign SNI (example.com) sent directly to instagram.com IP:443!
	add(runRepeated("1-DIRECT-IG", "tls_benign_sni_to_ig_ip", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("example.com", 0, 0, false)
		return probeRawClientHello(igAddr443, wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	// 1.3 Plain HTTP Host: instagram.com on :80
	add(runRepeated("1-DIRECT-IG", "http80_host_instagram", igAddr80, 2, func(i int) (bool, string) {
		return probePlainHTTP(igAddr80, "instagram.com")
	}))

	// 1.4 Classic 1-segment TLS ClientHello SNI=instagram.com
	add(runRepeated("1-DIRECT-IG", "tls_classic_sni_instagram", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		return probeRawClientHello(igAddr443, wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	// 1.5 PQ 2-segment uTLS Chrome_Auto SNI=instagram.com
	add(runRepeated("1-DIRECT-IG", "tls_pq_chrome_sni_instagram", igAddr443, 2, func(i int) (bool, string) {
		return probeUTLS(igAddr443, "instagram.com", utls.HelloChrome_Auto)
	}))

	// 1.6 IEEE S&P 2025 TLO #1: TLS Record Splitting inside SNI (single TCP write!)
	add(runRepeated("1-DIRECT-IG", "tlo1_tls_record_split_1pkt", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		idx := bytes.Index(hs, []byte("instagram.com"))
		return probeRawClientHello(igAddr443, wrapTLSRecords(hs, 0x0301, []int{idx + 5}), false, 0)
	}))

	// 1.7 IEEE S&P 2025 TLO #1b: TLS Record Splitting + 2 TCP writes (5ms gap)
	add(runRepeated("1-DIRECT-IG", "tlo1b_tls_record_split_2writes", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		idx := bytes.Index(hs, []byte("instagram.com"))
		return probeRawClientHello(igAddr443, wrapTLSRecords(hs, 0x0301, []int{idx + 5}), true, 5*time.Millisecond)
	}))

	// 1.8 IEEE S&P 2025 TLO #2: TCP Split inside single TLS record (split "insta" | "gram.com")
	add(runRepeated("1-DIRECT-IG", "tlo2_tcp_split_sni_2writes", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		rec := makeRecord(0x0301, hs)
		idx := bytes.Index(rec, []byte("instagram.com"))
		return probeRawClientHello(igAddr443, [][]byte{rec[:idx+4], rec[idx+4:]}, true, 5*time.Millisecond)
	}))

	// 1.9 IEEE S&P 2025 TLO #3: Pre-SNI RFC 7685 Padding (1350B BEFORE SNI -> pushes SNI into 2nd TCP segment!)
	add(runRepeated("1-DIRECT-IG", "tlo3_pre_sni_padding_1350B", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 1350, 0, false)
		return probeRawClientHello(igAddr443, wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	// 1.10 IEEE S&P 2025 TLO #4: Legacy TLS Record Version 0x0300 (SSL 3.0 record header)
	add(runRepeated("1-DIRECT-IG", "tlo4_record_ver_0x0300", igAddr443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		return probeRawClientHello(igAddr443, wrapTLSRecords(hs, 0x0300, nil), false, 0)
	}))

	// 1.11 Direct QUIC v1 (UDP :443) to instagram.com
	add(runRepeated("1-DIRECT-IG", "quic_v1_sni_instagram", igAddr443, 2, func(i int) (bool, string) {
		return probeQUIC(igAddr443, "instagram.com")
	}))

	// =========================================================================
	// PART 2B: TWO-SIDED CENSORED SNI (instagram.com) & TLO ON OUR SERVER 2.26.137.58!
	// (Run BEFORE 2A so :443 is fresh and unblackholed!)
	// =========================================================================
	log.Println("=== PART 2B: TWO-SIDED CENSORED SNI & TLO ON 2.26.137.58 ===")
	s443 := fmt.Sprintf("%s:443", *srv)
	add(runRepeated("2B-SRV-SNI", "tls_443_benign_sni_control", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("cdn.example.net", 0, 0, false)
		return probeRawClientHello(s443, wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))
	add(runRepeated("2B-SRV-SNI", "tls_443_sni_instagram", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		return probeRawClientHello(s443, wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))
	add(runRepeated("2B-SRV-SNI", "tlo_443_record_split_1pkt_ig", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		idx := bytes.Index(hs, []byte("instagram.com"))
		return probeRawClientHello(s443, wrapTLSRecords(hs, 0x0301, []int{idx + 5}), false, 0)
	}))
	add(runRepeated("2B-SRV-SNI", "tlo_443_record_split_2writes_ig", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		idx := bytes.Index(hs, []byte("instagram.com"))
		return probeRawClientHello(s443, wrapTLSRecords(hs, 0x0301, []int{idx + 5}), true, 5*time.Millisecond)
	}))
	add(runRepeated("2B-SRV-SNI", "tlo_443_tcp_split_sni_ig", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		rec := makeRecord(0x0301, hs)
		idx := bytes.Index(rec, []byte("instagram.com"))
		return probeRawClientHello(s443, [][]byte{rec[:idx+4], rec[idx+4:]}, true, 5*time.Millisecond)
	}))
	add(runRepeated("2B-SRV-SNI", "tlo_443_pre_sni_pad_1350B_ig", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 1350, 0, false)
		return probeRawClientHello(s443, wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))
	add(runRepeated("2B-SRV-SNI", "tlo_443_record_ver_0x0300_ig", s443, 2, func(i int) (bool, string) {
		hs := buildRawClientHello("instagram.com", 0, 0, false)
		return probeRawClientHello(s443, wrapTLSRecords(hs, 0x0300, nil), false, 0)
	}))
	add(runRepeated("2B-SRV-SNI", "http_14461_host_instagram", fmt.Sprintf("%s:14461", *srv), 2, func(i int) (bool, string) {
		return probePlainHTTP(fmt.Sprintf("%s:14461", *srv), "instagram.com")
	}))
	add(runRepeated("2B-SRV-SNI", "quic_443_sni_cdn_control", s443, 2, func(i int) (bool, string) {
		return probeQUIC(s443, "cdn.example.net")
	}))
	add(runRepeated("2B-SRV-SNI", "quic_443_sni_instagram", s443, 2, func(i int) (bool, string) {
		return probeQUIC(s443, "instagram.com")
	}))
	add(runRepeated("2B-SRV-SNI", "quic_14453_sni_instagram", fmt.Sprintf("%s:14453", *srv), 2, func(i int) (bool, string) {
		return probeQUIC(fmt.Sprintf("%s:14453", *srv), "instagram.com")
	}))

	// =========================================================================
	// PART 2A: FACTORIAL ISOLATION OF THE 3-STRIKE MULTI-SEGMENT BLACKHOLE!
	// Each factor runs on its own clean isolated port!
	// =========================================================================
	log.Println("=== PART 2A: FACTORIAL ISOLATION OF 3-STRIKE TSPU BLACKHOLE ===")

	// F1: Classic 517B ClientHello on :14450 (6 rapid flows -> control)
	add(runRepeated("2A-3STRIKE", "p14450_classic_517B_1seg", fmt.Sprintf("%s:14450", *srv), 6, func(i int) (bool, string) {
		return probeUTLS(fmt.Sprintf("%s:14450", *srv), "cdn.example.net", utls.HelloChrome_120)
	}))

	// F2: Padded 1380B ClientHello (1 single TCP segment <1440B!) on :14451
	add(runRepeated("2A-3STRIKE", "p14451_padded_1380B_1seg", fmt.Sprintf("%s:14451", *srv), 6, func(i int) (bool, string) {
		hs := buildRawClientHello("cdn.example.net", 0, 1180, false)
		return probeRawClientHello(fmt.Sprintf("%s:14451", *srv), wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	// F3: Padded 1560B ClientHello (2 TCP segments 1440+120 WITHOUT PQ ML-KEM!) on :14452
	add(runRepeated("2A-3STRIKE", "p14452_padded_1560B_2seg_noPQ", fmt.Sprintf("%s:14452", *srv), 6, func(i int) (bool, string) {
		hs := buildRawClientHello("cdn.example.net", 0, 1360, false)
		return probeRawClientHello(fmt.Sprintf("%s:14452", *srv), wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	// F4: Real PQ Chrome_Auto (~1725B) ON PORT 443/tcp (does port 443 get exempted?!)
	add(runRepeated("2A-3STRIKE", "p443_pq_1725B_cdn_sni", s443, 6, func(i int) (bool, string) {
		return probeUTLS(s443, "cdn.example.net", utls.HelloChrome_Auto)
	}))

	// F5: Real PQ Chrome_Auto (~1725B) on high port :14454 WITH Russian whitelisted SNI (ya.ru)!
	add(runRepeated("2A-3STRIKE", "p14454_pq_1725B_sni_yaru", fmt.Sprintf("%s:14454", *srv), 6, func(i int) (bool, string) {
		return probeUTLS(fmt.Sprintf("%s:14454", *srv), "ya.ru", utls.HelloChrome_Auto)
	}))

	// F6: 2-write TCP split of small 517B ClientHello (100B + 417B) on :14455 (tests 2 segments <1440B!)
	add(runRepeated("2A-3STRIKE", "p14455_small_517B_2writes", fmt.Sprintf("%s:14455", *srv), 6, func(i int) (bool, string) {
		hs := buildRawClientHello("cdn.example.net", 0, 0, false)
		rec := makeRecord(0x0301, hs)
		return probeRawClientHello(fmt.Sprintf("%s:14455", *srv), [][]byte{rec[:100], rec[100:]}, true, 5*time.Millisecond)
	}))

	// F7: SCOPE TEST — Immediately re-probe clean :14450 after :14452/:14454/:443 tests!
	add(runRepeated("2A-3STRIKE", "scope_check_p14450_after_tripping", fmt.Sprintf("%s:14450", *srv), 2, func(i int) (bool, string) {
		return probeUTLS(fmt.Sprintf("%s:14450", *srv), "cdn.example.net", utls.HelloChrome_120)
	}))

	// =========================================================================
	// PART 2C: 16KB CUTOFF, UPGEN (USENIX'25), WIREGUARD/AWG, OPENVPN, TLS ECH!
	// =========================================================================
	log.Println("=== PART 2C: 16KB RULE, UPGEN, WIREGUARD/AWG, OPENVPN, ECH ===")

	// Raw random 64KB transfer on :14456
	add(runRepeated("2C-PROTOS", "p14456_raw_random_64KB", fmt.Sprintf("%s:14456", *srv), 2, func(i int) (bool, string) {
		return probe64KCutoff(fmt.Sprintf("%s:14456", *srv), "raw-random")
	}))

	// UPGen (USENIX'25) synthetic structured unknown protocol 64KB on :14457
	add(runRepeated("2C-PROTOS", "p14457_upgen_64KB", fmt.Sprintf("%s:14457", *srv), 2, func(i int) (bool, string) {
		return probe64KCutoff(fmt.Sprintf("%s:14457", *srv), "upgen")
	}))

	// WireGuard Handshake Initiation (exact 148B: 0x01 0x00 0x00 0x00 + random) on :14458/udp
	wgInit := make([]byte, 148)
	wgInit[0] = 0x01
	_, _ = rand.Read(wgInit[4:])
	add(runRepeated("2C-PROTOS", "p14458_wireguard_init_148B_udp", fmt.Sprintf("%s:14458", *srv), 4, func(i int) (bool, string) {
		_, _ = rand.Read(wgInit[4:])
		return probeUDPSignature(fmt.Sprintf("%s:14458", *srv), wgInit)
	}))

	// AmneziaWG obfuscated UDP handshake (custom magic + junk padding 212B) on :14458/udp
	awgInit := make([]byte, 212)
	binary.LittleEndian.PutUint32(awgInit[0:4], 0x4a7b2c19)
	_, _ = rand.Read(awgInit[4:])
	add(runRepeated("2C-PROTOS", "p14458_amneziawg_obfs_212B_udp", fmt.Sprintf("%s:14458", *srv), 4, func(i int) (bool, string) {
		_, _ = rand.Read(awgInit[4:])
		return probeUDPSignature(fmt.Sprintf("%s:14458", *srv), awgInit)
	}))

	// OpenVPN UDP P_CONTROL_HARD_RESET_CLIENT_V2 (0x38 + 8B sid + ...) on :14459/udp
	ovpnUDP := make([]byte, 54)
	ovpnUDP[0] = 0x38
	_, _ = rand.Read(ovpnUDP[1:])
	add(runRepeated("2C-PROTOS", "p14459_openvpn_hardreset_udp", fmt.Sprintf("%s:14459", *srv), 4, func(i int) (bool, string) {
		_, _ = rand.Read(ovpnUDP[1:])
		return probeUDPSignature(fmt.Sprintf("%s:14459", *srv), ovpnUDP)
	}))

	// OpenVPN TCP P_CONTROL_HARD_RESET_CLIENT_V2 64KB on :14459/tcp
	add(runRepeated("2C-PROTOS", "p14459_openvpn_tcp_64KB", fmt.Sprintf("%s:14459", *srv), 2, func(i int) (bool, string) {
		return probe64KCutoff(fmt.Sprintf("%s:14459", *srv), "openvpn-tcp")
	}))

	// TLS 1.3 with ECH extension (0xfe0d) + outer SNI cloudflare-ech.com on :14460/tcp
	add(runRepeated("2C-PROTOS", "p14460_tls_ech_0xfe0d_cfech", fmt.Sprintf("%s:14460", *srv), 4, func(i int) (bool, string) {
		hs := buildRawClientHello("cloudflare-ech.com", 0, 0, true)
		return probeRawClientHello(fmt.Sprintf("%s:14460", *srv), wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	// TLS 1.3 with ECH extension (0xfe0d) + outer SNI cdn.example.net on :14460/tcp
	add(runRepeated("2C-PROTOS", "p14460_tls_ech_0xfe0d_customsni", fmt.Sprintf("%s:14460", *srv), 4, func(i int) (bool, string) {
		hs := buildRawClientHello("cdn.example.net", 0, 0, true)
		return probeRawClientHello(fmt.Sprintf("%s:14460", *srv), wrapTLSRecords(hs, 0x0301, nil), false, 0)
	}))

	data, _ := json.MarshalIndent(all, "", "  ")
	_ = os.WriteFile(*outPath, data, 0644)
	log.Printf("=== TSPU ANATOMY COMPLETE. Saved %s ===", *outPath)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
