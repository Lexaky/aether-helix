package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"os"
	"sync"
	"time"

	"proto-lab/pkg/aether/helix_crypto"
	"proto-lab/pkg/aether/morph"
)

type WireRecord struct {
	Dir    int     `json:"d"`
	Len    int     `json:"l"`
	TimeMs float64 `json:"t"`
}

type CapturedFlow struct {
	Label      string       `json:"label"`
	Site       string       `json:"site"`
	Records    []WireRecord `json:"records"`
	C2SCount   int          `json:"c2s_count"`
	S2CCount   int          `json:"s2c_count"`
	TotalBytes int          `json:"total_bytes"`
}

type tlsTapConn struct {
	net.Conn
	t0      time.Time
	mu      sync.Mutex
	records []WireRecord
	c2sBuf  []byte
	s2cBuf  []byte
}

func (t *tlsTapConn) parseInto(dir int, buf *[]byte, chunk []byte) {
	*buf = append(*buf, chunk...)
	for len(*buf) >= 5 {
		rtype := (*buf)[0]
		rlen := int(binary.BigEndian.Uint16((*buf)[3:5]))
		if len(*buf) < 5+rlen {
			break
		}
		if rtype == 0x17 && rlen > 0 {
			t.records = append(t.records, WireRecord{
				Dir:    dir,
				Len:    rlen,
				TimeMs: float64(time.Since(t.t0).Microseconds()) / 1000.0,
			})
		}
		*buf = (*buf)[5+rlen:]
	}
}

func (t *tlsTapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.mu.Lock()
		t.parseInto(+1, &t.c2sBuf, p[:n])
		t.mu.Unlock()
	}
	return n, err
}

func (t *tlsTapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.parseInto(-1, &t.s2cBuf, p[:n])
		t.mu.Unlock()
	}
	return n, err
}

func genCert() tls.Certificate {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func captureV6Flow(cert tls.Certificate, mcPriv *helix_crypto.McEliecePrivateKey, rng *mrand.Rand) CapturedFlow {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()

	// Realistic web browsing workload (1..4 exchanges matching real HTTPS sessions)
	nEx := 1 + rng.Intn(4)
	reqSizes := make([]int, nEx)
	respSizes := make([]int, nEx)
	for i := 0; i < nEx; i++ {
		reqSizes[i] = 120 + rng.Intn(420)
		if rng.Float64() < 0.35 {
			respSizes[i] = 4500 + rng.Intn(22000)
		} else {
			respSizes[i] = 600 + rng.Intn(4200)
		}
	}

	sTLS := &tls.Config{
		Certificates:                []tls.Certificate{cert},
		MinVersion:                  tls.VersionTLS13,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
	}
	cTLS := &tls.Config{
		InsecureSkipVerify:          true,
		MinVersion:                  tls.VersionTLS13,
		DynamicRecordSizingDisabled: true,
	}

	const psk = "helix-v6-ci-capture-psk-2026"
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		tc := tls.Server(raw, sTLS)
		if err := tc.Handshake(); err != nil {
			return
		}
		ss, err := helix_crypto.ServerHandshake(tc, psk, nil, helix_crypto.Options{McElieceServerPriv: mcPriv})
		if err != nil {
			return
		}
		defer ss.Close()
		buf := make([]byte, 32768)
		for i := 0; i < nEx; i++ {
			if _, err := io.ReadFull(ss, buf[:reqSizes[i]]); err != nil {
				return
			}
			resp := make([]byte, respSizes[i])
			_, _ = ss.Write(resp)
		}
	}()

	raw, _ := net.Dial("tcp", ln.Addr().String())
	tap := &tlsTapConn{Conn: raw, t0: time.Now()}
	tc := tls.Client(tap, cTLS)
	_ = tc.Handshake()
	cs, err := helix_crypto.ClientHandshake(tc, psk, helix_crypto.Options{McElieceServerPub: mcPriv.Public})
	if err == nil {
		buf := make([]byte, 32768)
		for i := 0; i < nEx; i++ {
			req := make([]byte, reqSizes[i])
			_, _ = cs.Write(req)
			_, _ = io.ReadFull(cs, buf[:respSizes[i]])
		}
		_ = cs.Close()
	}
	_ = tc.Close()
	<-done

	tap.mu.Lock()
	recs := append([]WireRecord(nil), tap.records...)
	tap.mu.Unlock()
	c2s, s2c, tot := 0, 0, 0
	for _, r := range recs {
		if r.Dir > 0 {
			c2s++
		} else {
			s2c++
		}
		tot += r.Len
	}
	return CapturedFlow{Label: "helix_v6", Site: "helix-v6-mceliece-n11", Records: recs, C2SCount: c2s, S2CCount: s2c, TotalBytes: tot}
}

func main() {
	mcPriv, err := helix_crypto.DeriveMcEliecePDKKey([]byte("helix-v6-ci-capture-seed"))
	if err != nil {
		panic(err)
	}
	cert := genCert()
	rng := mrand.New(mrand.NewSource(2026))

	// Load existing real benign + v4 + v5.1 flows
	var existing []CapturedFlow
	if b, err := os.ReadFile("experiments/v5_lab/wave3_hypotheses/real_flows.json"); err == nil {
		_ = json.Unmarshal(b, &existing)
	}
	var out []CapturedFlow
	for _, f := range existing {
		if f.Label != "helix_v6" {
			out = append(out, f)
		}
	}

	t0 := time.Now()
	for i := 0; i < 200; i++ {
		out = append(out, captureV6Flow(cert, mcPriv, rng))
	}
	fmt.Printf("Captured 200 REAL TLS 1.3 Helix v6.0 flows in %.2fs (total dataset=%d flows)\n",
		time.Since(t0).Seconds(), len(out))

	// Also export 200 N12 conditionally perturbed templates for C2ST verification!
	type c2stSample struct {
		C2S []int `json:"c2s"`
		S2C []int `json:"s2c"`
	}
	pert := make([]c2stSample, 200)
	for i := 0; i < 200; i++ {
		tpl := morph.SamplePerturbedTemplate(morph.WorkloadClass(i % 3))
		// Convert back to TLS wire record lengths (+17) for apples-to-apples C2ST vs real benign!
		c2 := make([]int, len(tpl.C2S))
		for j, v := range tpl.C2S {
			c2[j] = v + 17
		}
		s2 := make([]int, len(tpl.S2C))
		for j, v := range tpl.S2C {
			s2[j] = v + 17
		}
		pert[i] = c2stSample{C2S: c2, S2C: s2}
	}

	_ = os.MkdirAll("experiments/v6_lab", 0755)
	fb, _ := json.Marshal(out)
	_ = os.WriteFile("experiments/v6_lab/real_flows_v6.json", fb, 0644)
	pb, _ := json.Marshal(pert)
	_ = os.WriteFile("experiments/v6_lab/n12_perturbed_templates.json", pb, 0644)
}
