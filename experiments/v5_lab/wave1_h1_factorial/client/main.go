package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	utls "github.com/refraction-networking/utls"
)

type TrialDetail struct {
	Trial     int     `json:"trial"`
	Pass      bool    `json:"pass"`
	BytesRecv int     `json:"bytes_recv"`
	RTTMs     float64 `json:"rtt_ms"`
	Outcome   string  `json:"outcome"`
}

type CellResult struct {
	Port        int           `json:"port"`
	CellID      string        `json:"cell_id"`
	Description string        `json:"description"`
	CHBytes     int           `json:"client_hello_bytes"`
	Passed      int           `json:"passed"`
	Total       int           `json:"total"`
	PassPattern string        `json:"pass_pattern"`
	FirstFailAt int           `json:"first_fail_at"` // 0 = no fail
	MeanRTTMs   float64       `json:"mean_rtt_ms"`
	Trials      []TrialDetail `json:"trials"`
}

type H2CooldownCheck struct {
	TrippedPort      int    `json:"tripped_port"`
	CleanPortStillOK bool   `json:"clean_port_still_ok"`
	After15sPass     bool   `json:"after_15s_pass"`
	After45sPass     bool   `json:"after_45s_pass"`
	Note             string `json:"note"`
}

type Wave1Report struct {
	Timestamp string            `json:"timestamp"`
	Host      string            `json:"host"`
	SNI       string            `json:"sni"`
	Cells     []CellResult      `json:"cells"`
	H2Check   *H2CooldownCheck  `json:"h2_cooldown_check,omitempty"`
}

type chSpec struct {
	sni           string
	padLen        int
	includePQFull bool // real X25519MLKEM768 (0x11ec, 1216B key_share!)
	includePQStub bool // 0x11ec in supported_groups ONLY (small 1-seg ClientHello!)
	includeECH    bool // valid RFC ECH outer extension (0xfe0d)
	split2Writes  bool // send in 2 TCP writes (2 segments)
}

func buildValidClientHello(sp chSpec) []byte {
	var exts bytes.Buffer
	writeExt := func(t uint16, d []byte) {
		_ = binary.Write(&exts, binary.BigEndian, t)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(d)))
		exts.Write(d)
	}

	// 1. SNI (0x0000)
	var sniBuf bytes.Buffer
	_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sp.sni)+3))
	sniBuf.WriteByte(0x00)
	_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sp.sni)))
	sniBuf.WriteString(sp.sni)
	writeExt(0x0000, sniBuf.Bytes())

	// 2. Supported Versions (TLS 1.3 + 1.2)
	writeExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})

	// 3. Supported Groups
	if sp.includePQFull || sp.includePQStub {
		writeExt(0x000a, []byte{0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17})
	} else {
		writeExt(0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	}

	// 4. Signature Algorithms
	writeExt(0x000d, []byte{0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01})

	// 5. Key Share (0x0033)
	var ksEntries bytes.Buffer
	if sp.includePQFull {
		// Real ML-KEM-768 ek (1184B) + X25519 (32B) = 1216B for group 0x11ec!
		dk, _ := mlkem.GenerateKey768()
		xPub := make([]byte, 32)
		_, _ = rand.Read(xPub)
		pqShare := append(dk.EncapsulationKey().Bytes(), xPub...)
		_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x11ec))
		_ = binary.Write(&ksEntries, binary.BigEndian, uint16(len(pqShare)))
		ksEntries.Write(pqShare)
	}
	xPub2 := make([]byte, 32)
	_, _ = rand.Read(xPub2)
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(32))
	ksEntries.Write(xPub2)
	var ks bytes.Buffer
	_ = binary.Write(&ks, binary.BigEndian, uint16(ksEntries.Len()))
	ks.Write(ksEntries.Bytes())
	writeExt(0x0033, ks.Bytes())

	// 6. ALPN http/1.1 — FIXED F1! 0x0009 = 1 + 8 bytes!
	writeExt(0x0010, []byte{0x00, 0x09, 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	// 7. Valid ECH outer extension (0xfe0d) per draft-ietf-tls-esni-18:
	// [1B type=0x00 outer][2B kdf_id=0x0001][2B aead_id=0x0001][1B config_id][2B enc_len=32][32B enc][2B payload_len=144][144B payload]
	if sp.includeECH {
		var ech bytes.Buffer
		ech.WriteByte(0x00)                               // outer
		ech.Write([]byte{0x00, 0x01, 0x00, 0x01})         // HKDF-SHA256, AES-128-GCM
		ech.WriteByte(0x42)                               // config_id
		ech.Write([]byte{0x00, 0x20})                     // enc len = 32
		enc := make([]byte, 32)
		_, _ = rand.Read(enc)
		ech.Write(enc)
		ech.Write([]byte{0x00, 0x90}) // payload len = 144
		pay := make([]byte, 144)
		_, _ = rand.Read(pay)
		ech.Write(pay)
		writeExt(0xfe0d, ech.Bytes())
	}

	// 8. RFC 7685 Padding (0x0015)
	if sp.padLen > 0 {
		writeExt(0x0015, make([]byte, sp.padLen))
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body.Write(rnd)
	body.WriteByte(32)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body.Write(sid)
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b}
	_ = binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		_ = binary.Write(&body, binary.BigEndian, c)
	}
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hs := make([]byte, 4+body.Len())
	hs[0] = 0x01
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func probeRawClientHello(addr string, sp chSpec) (TrialDetail, int) {
	rec := buildValidClientHello(sp)
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "dial:" + err.Error()}, len(rec)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(3500 * time.Millisecond))

	if sp.split2Writes {
		half := len(rec) / 2
		if _, err := conn.Write(rec[:half]); err != nil {
			return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "write1:" + err.Error()}, len(rec)
		}
		time.Sleep(10 * time.Millisecond)
		if _, err := conn.Write(rec[half:]); err != nil {
			return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "write2:" + err.Error()}, len(rec)
		}
	} else {
		if _, err := conn.Write(rec); err != nil {
			return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "write:" + err.Error()}, len(rec)
		}
	}

	buf := make([]byte, 4096)
	n, rerr := conn.Read(buf)
	rtt := float64(time.Since(t0).Microseconds()) / 1000.0
	if n >= 6 && buf[0] == 0x16 && buf[5] == 0x02 {
		return TrialDetail{Pass: true, BytesRecv: n, RTTMs: rtt, Outcome: "ServerHello_OK"}, len(rec)
	}
	if n >= 7 && buf[0] == 0x15 {
		return TrialDetail{Pass: false, BytesRecv: n, RTTMs: rtt, Outcome: fmt.Sprintf("TLS_ALERT_0x%02x", buf[6])}, len(rec)
	}
	if rerr != nil {
		return TrialDetail{Pass: false, BytesRecv: n, RTTMs: rtt, Outcome: "timeout_or_rst:" + rerr.Error()}, len(rec)
	}
	return TrialDetail{Pass: false, BytesRecv: n, RTTMs: rtt, Outcome: fmt.Sprintf("unexpected_0x%02x", buf[0])}, len(rec)
}

func probeUTLS(addr, sni string, cid utls.ClientHelloID) (TrialDetail, int) {
	t0 := time.Now()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "dial:" + err.Error()}, 0
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3500 * time.Millisecond))

	uc := utls.UClient(raw, &utls.Config{ServerName: sni, InsecureSkipVerify: true}, cid)
	if err := uc.BuildHandshakeState(); err != nil {
		return TrialDetail{Pass: false, Outcome: "build:" + err.Error()}, 0
	}
	chLen := len(uc.HandshakeState.Hello.Raw)
	if err := uc.Handshake(); err != nil {
		return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "hs:" + err.Error()}, chLen
	}
	// Read full 24KB payload to confirm >16KB survival too!
	buf := make([]byte, 24576)
	n, rerr := io.ReadFull(uc, buf)
	rtt := float64(time.Since(t0).Microseconds()) / 1000.0
	if rerr != nil && n < 16384 {
		return TrialDetail{Pass: false, BytesRecv: n, RTTMs: rtt, Outcome: fmt.Sprintf("cut_at_%dB:%v", n, rerr)}, chLen
	}
	return TrialDetail{Pass: true, BytesRecv: n, RTTMs: rtt, Outcome: "TLS13_24KB_OK"}, chLen
}

func probeStdTLS(addr, sni string) (TrialDetail, int) {
	t0 := time.Now()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "dial:" + err.Error()}, 0
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	tc := tls.Client(raw, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := tc.Handshake(); err != nil {
		return TrialDetail{Pass: false, RTTMs: float64(time.Since(t0).Microseconds()) / 1000.0, Outcome: "hs:" + err.Error()}, 0
	}
	buf := make([]byte, 24576)
	n, rerr := io.ReadFull(tc, buf)
	rtt := float64(time.Since(t0).Microseconds()) / 1000.0
	if rerr != nil && n < 16384 {
		return TrialDetail{Pass: false, BytesRecv: n, RTTMs: rtt, Outcome: fmt.Sprintf("cut_at_%dB:%v", n, rerr)}, 0
	}
	return TrialDetail{Pass: true, BytesRecv: n, RTTMs: rtt, Outcome: "StdGoPQ_24KB_OK"}, 1550
}

func main() {
	host := flag.String("host", "2.26.137.58", "Target host")
	basePort := flag.Int("base", 18450, "Base port (8 ports)")
	sni := flag.String("sni", "github.com", "Benign SNI")
	trials := flag.Int("n", 10, "Trials per cell")
	checkH2 := flag.Bool("h2", true, "Run H2 15s/45s cooldown check if any port trips")
	outPath := flag.String("out", "experiments/v5_lab/wave1_h1_factorial/results.json", "Output JSON")
	flag.Parse()

	type cellDef struct {
		offset int
		id     string
		desc   string
		run    func(addr string) (TrialDetail, int)
	}

	cells := []cellDef{
		{0, "H1-C0", "Control: Benign ~517B, 1-seg, NO-PQ, NO-ECH (fixed ALPN 0x0009)", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 320})
		}},
		{1, "H1-C1", "Large 1-Seg (~1380B), NO-PQ, NO-ECH", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 1180})
		}},
		{2, "H1-C2", "Large 2-Seg (~1720B, >MTU), NO-PQ, NO-ECH", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 1520})
		}},
		{3, "H1-C3", "Small (~517B) 2-TCP-Writes Split, NO-PQ, NO-ECH", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 320, split2Writes: true})
		}},
		{4, "H1-C4", "Small (~517B) 1-Seg + Valid ECH (0xfe0d), NO-PQ", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 130, includeECH: true})
		}},
		{5, "H1-C5", "Small (~517B) 1-Seg + PQ Group 0x11EC stub (no 1216B KeyShare)", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 318, includePQStub: true})
		}},
		{6, "H1-C6", "Full PQ X25519MLKEM768 KeyShare (~1720B, 2-seg, raw valid)", func(a string) (TrialDetail, int) {
			return probeRawClientHello(a, chSpec{sni: *sni, padLen: 260, includePQFull: true})
		}},
		{7, "H1-C7", "Real uTLS HelloChrome_Auto (Chrome 131+ PQ X25519MLKEM768) + 24KB", func(a string) (TrialDetail, int) {
			return probeUTLS(a, *sni, utls.HelloChrome_Auto)
		}},
	}
	_ = probeStdTLS

	rep := Wave1Report{
		Timestamp: time.Now().Format(time.RFC3339),
		Host:      *host,
		SNI:       *sni,
	}

	fmt.Printf("=== WAVE 1: FIXED-F1 FACTORIAL EXPERIMENT H1 + H2 -> %s (SNI=%s, n=%d/cell) ===\n", *host, *sni, *trials)
	trippedPort := 0
	var trippedRun func(string) (TrialDetail, int)

	for _, cd := range cells {
		port := *basePort + cd.offset
		addr := fmt.Sprintf("%s:%d", *host, port)
		cr := CellResult{Port: port, CellID: cd.id, Description: cd.desc, Total: *trials}
		pat := make([]byte, *trials)
		var rttSum float64
		for i := 0; i < *trials; i++ {
			td, chLen := cd.run(addr)
			td.Trial = i + 1
			if chLen > 0 {
				cr.CHBytes = chLen
			}
			cr.Trials = append(cr.Trials, td)
			if td.Pass {
				cr.Passed++
				pat[i] = 'P'
				rttSum += td.RTTMs
			} else {
				pat[i] = 'F'
				if cr.FirstFailAt == 0 {
					cr.FirstFailAt = i + 1
				}
			}
			time.Sleep(120 * time.Millisecond)
		}
		cr.PassPattern = string(pat)
		if cr.Passed > 0 {
			cr.MeanRTTMs = rttSum / float64(cr.Passed)
		}
		rep.Cells = append(rep.Cells, cr)
		fmt.Printf("  %-5s :%d CH=%4dB | %2d/%-2d [%s] meanRTT=%5.1fms | %s\n",
			cr.CellID, cr.Port, cr.CHBytes, cr.Passed, cr.Total, cr.PassPattern, cr.MeanRTTMs, cr.Description)
		if cr.Passed < cr.Total {
			lastFail := ""
			for _, t := range cr.Trials {
				if !t.Pass {
					lastFail = t.Outcome
					break
				}
			}
			fmt.Printf("        -> first fail #%d: %s\n", cr.FirstFailAt, lastFail)
			if trippedPort == 0 && cr.Passed > 0 { // classic strike pattern!
				trippedPort = port
				trippedRun = cd.run
			}
		}
	}

	if *checkH2 && trippedPort > 0 {
		fmt.Printf("\n=== [H2] 3-STRIKE SCOPE & COOLDOWN CHECK on tripped port :%d ===\n", trippedPort)
		cleanTD, _ := cells[0].run(fmt.Sprintf("%s:%d", *host, *basePort))
		fmt.Printf("  Clean port :%d immediately after trip -> pass=%v (%s)\n", *basePort, cleanTD.Pass, cleanTD.Outcome)
		time.Sleep(15 * time.Second)
		t15, _ := trippedRun(fmt.Sprintf("%s:%d", *host, trippedPort))
		fmt.Printf("  Tripped port :%d after 15s -> pass=%v (%s)\n", trippedPort, t15.Pass, t15.Outcome)
		time.Sleep(30 * time.Second)
		t45, _ := trippedRun(fmt.Sprintf("%s:%d", *host, trippedPort))
		fmt.Printf("  Tripped port :%d after 45s -> pass=%v (%s)\n", trippedPort, t45.Pass, t45.Outcome)
		rep.H2Check = &H2CooldownCheck{
			TrippedPort:      trippedPort,
			CleanPortStillOK: cleanTD.Pass,
			After15sPass:     t15.Pass,
			After45sPass:     t45.Pass,
		}
	}

	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(*outPath, b, 0644)
	fmt.Printf("\nSaved Wave 1 results to %s\n", *outPath)
}
