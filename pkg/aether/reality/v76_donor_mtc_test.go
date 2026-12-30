package reality

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/morph"
)

func TestV76MTCAndMultiRecordPQCCertClassification(t *testing.T) {
	// 1. Standard X.509 4-record flight
	c1, tot1, cv1, fin1, recs1 := parsePreCFServerFlight([]int{48, 2850, 96, 53})
	if c1 != 2850 || tot1 != 2850 || cv1 != 96 || fin1 != 53 || recs1 != 1 {
		t.Fatalf("standard 4-record parse mismatch: %d %d %d %d %d", c1, tot1, cv1, fin1, recs1)
	}
	if fmt1 := ClassifyDonorCertFormat(tot1, nil); fmt1 != CertFormatX509 {
		t.Fatalf("expected x509, got %q", fmt1)
	}

	// 2. Compact IETF 127 Merkle Tree Certificate (<1200B inclusion proof)
	_, totMTC, _, _, _ := parsePreCFServerFlight([]int{48, 680, 96, 53})
	if fmtMTC := ClassifyDonorCertFormat(totMTC, nil); fmtMTC != CertFormatMTCCompact {
		t.Fatalf("expected mtc_compact for 680B cert, got %q", fmtMTC)
	}

	// 2b. Explicit MTC OID detection even on medium-sized leaf cert
	leafWithMTC := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: mtcExtensionOIDs[0], Value: []byte{0x05, 0x00}}},
	}
	if fmtOID := ClassifyDonorCertFormat(2400, leafWithMTC); fmtOID != CertFormatMTCCompact {
		t.Fatalf("expected mtc_compact via MTC OID, got %q", fmtOID)
	}

	// 3. 2027 Multi-Record PQC ML-DSA Certificate chain (~23KB split across 16401B + 6800B records!)
	cPQC, totPQC, cvPQC, finPQC, recsPQC := parsePreCFServerFlight([]int{48, 16401, 6800, 3309, 53, 210})
	if cPQC != 16401 || totPQC != 23201 || cvPQC != 3309 || finPQC != 53 || recsPQC != 2 {
		t.Fatalf("multi-record PQC parse mismatch: first=%d total=%d cv=%d fin=%d recs=%d",
			cPQC, totPQC, cvPQC, finPQC, recsPQC)
	}
	if fmtPQC := ClassifyDonorCertFormat(totPQC, nil); fmtPQC != CertFormatPQCChain {
		t.Fatalf("expected pqc_chain, got %q", fmtPQC)
	}

	// 4. EffectiveCertTargetLen honors both compact MTC (680B) and large PQC (23201B, capped <=32768B)
	pMTC := &DonorProfile{TargetCertRecLen: 680, CertFlightTotalBytes: 680}
	if got := pMTC.EffectiveCertTargetLen(); got != 680 {
		t.Fatalf("expected 680 for MTC target, got %d", got)
	}
	pHuge := &DonorProfile{TargetCertRecLen: 16401, CertFlightTotalBytes: 42000}
	if got := pHuge.EffectiveCertTargetLen(); got != MaxPQCCertDERBudget {
		t.Fatalf("expected capped %d for huge PQC chain, got %d", MaxPQCCertDERBudget, got)
	}

	// 5. Parity material calibrates cleanly to compact MTC (~680B) without error!
	mat, err := newParityMaterial("mtc.example.org", pMTC, tls.Certificate{})
	if err != nil {
		t.Fatalf("newParityMaterial for MTC failed: %v", err)
	}
	if mat.targetDERLen != 650 {
		t.Fatalf("expected targetDERLen=650 for 680B MTC, got %d", mat.targetDERLen)
	}
}

func TestV76ProbeDonorTrafficProfileAgainstLocalH2Server(t *testing.T) {
	morph.ClearActiveDonorProfile()
	defer morph.ClearActiveDonorProfile()

	// Build a local TLS 1.3 + HTTP/2 mock donor server with realistic multi-record responses
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "donor-h2.local"},
		DNSNames:     []string{"donor-h2.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(bytes.Repeat([]byte("A"), 2400))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /private/\n"))
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write(bytes.Repeat([]byte{0x42}, 900))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	if err := http2.ConfigureServer(srv.Config, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	tp, err := ProbeDonorTrafficProfileAllowPrivate(ctx, addr, "donor-h2.local", 3, true)
	if err != nil {
		t.Fatalf("ProbeDonorTrafficProfile failed: %v", err)
	}
	if !tp.Valid() {
		t.Fatalf("expected valid DonorTrafficProfile, got %+v", tp)
	}
	if tp.DonorSNI != "donor-h2.local" {
		t.Fatalf("unexpected DonorSNI %q", tp.DonorSNI)
	}
	if len(tp.C2SRecords) < 3 || len(tp.S2CRecords) < 3 {
		t.Fatalf("expected >=3 C2S & S2C post-TLS H2 records, got c2s=%v s2c=%v", tp.C2SRecords, tp.S2CRecords)
	}

	// Publish to morph and verify StreamMorpher picks up this exact live donor footprint
	morph.SetActiveDonorProfile(tp)
	m := morph.NewStreamMorpher(true)
	if st := m.Stats(); !st.UsingDonorProfile || st.DonorSNI != "donor-h2.local" {
		t.Fatalf("StreamMorpher did not bind probed donor traffic profile: %+v", st)
	}
	t.Logf("PASS CenShaper H2 Probe: c2s=%v s2c=%v bursts=%v dir=%.2f meanIAT=%dms",
		tp.C2SRecords, tp.S2CRecords, tp.BurstLengths, tp.DirRatio50ms, tp.MeanIATMs)
}
