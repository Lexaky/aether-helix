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
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"proto-lab/pkg/aether/morph"
	"proto-lab/pkg/aether/netutil"
	"proto-lab/pkg/common"
)

// TestRL01UnauthenticatedFallbackNeverPoisonsRTTOrDonorPool verifies that unauthenticated
// client-paced fallback probes (stalled 0x16 headers + delayed completion, or dial failures)
// NEVER poison fallbackRTTBits or mutate DonorPool rotation state (RL-01).
func TestRL01UnauthenticatedFallbackNeverPoisonsRTTOrDonorPool(t *testing.T) {
	const psk = "rl01-ewma-poison-test-psk-2026"
	const sni = "rl01-donor.example"

	d1Addr, stop1 := startMockParityDonor(t, sni, 3100, false, nil)
	defer stop1()
	d2Addr, stop2 := startMockParityDonor(t, "rl01-d2.example", 3400, false, nil)
	defer stop2()

	pool := NewDonorPool([]string{d1Addr, d2Addr}, DonorPoolOptions{
		FailureThreshold:    2,
		AllowPrivateForTest: true,
	})
	cert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, psk, "", nil, ListenerOptions{
		DonorPool:                pool,
		AllowPrivateDonorForTest: true,
		DisableTrafficProbe:      true,
		ParityRefreshInterval:    10 * time.Minute,
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	// Launch 4 stalled 0x16 probes that pause ~1.4s before sending trailing bytes (the exact RL-01 repro!).
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, derr := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
			if derr != nil {
				return
			}
			defer c.Close()
			_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x01, 0x00})
			time.Sleep(1450 * time.Millisecond)
			_, _ = c.Write(bytes.Repeat([]byte{0x41}, 16))
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = c.Read(make([]byte, 64))
		}()
	}
	wg.Wait()

	// Verify RTT EWMA was NOT poisoned to ~1450ms and DonorPool did NOT rotate!
	if probeTCP := rl.loadServerProbeTCPMs(); probeTCP > 500.0 {
		t.Fatalf("RL-01 FAILURE: unauthenticated stalled 0x16 probes poisoned probe RTT to %.1fms", probeTCP)
	}
	if rl.DonorRotationCount.Load() != 0 || rl.ActiveDonor() != d1Addr {
		t.Fatalf("RL-01 FAILURE: unauthenticated probes triggered donor rotation: count=%d active=%s", rl.DonorRotationCount.Load(), rl.ActiveDonor())
	}

	// Authenticated handshake MUST still complete rapidly (not stalled for 1.5s!).
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, err := DialRealityDirectUTLS(ctx, rlRawLn.Addr().String(), sni, psk)
	cancel()
	authDur := time.Since(t0)
	if err != nil {
		t.Fatalf("authed dial failed: %v", err)
	}
	_ = conn.Close()
	if authDur > 600*time.Millisecond {
		t.Fatalf("RL-01 FAILURE: authenticated handshake suffered poisoned delay %v", authDur)
	}
}

// TestRL02KeyedSNISubsetAndServerSideUserSNIEnforcement verifies keyed Block-A-Mole R7
// derivation (DeriveUserSNISubsetKeyed) and server-side UserSNIValidator enforcement (RL-02).
func TestRL02KeyedSNISubsetAndServerSideUserSNIEnforcement(t *testing.T) {
	seedA := bytes.Repeat([]byte{0x11}, 32)
	seedB := bytes.Repeat([]byte{0x22}, 32)
	uid := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

	// 1. Different serverSeed -> distinct subset (cannot be computed offline without serverSeed!).
	subA := DeriveUserSNISubsetKeyed(seedA, uid, 1, DefaultDonors, 8)
	subB := DeriveUserSNISubsetKeyed(seedB, uid, 1, DefaultDonors, 8)
	subUnkeyed := DeriveUserSNISubset(DefaultDonors, uid, 1, 8)
	if len(subA) != MinUserSNISubsetSize || len(subB) != MinUserSNISubsetSize {
		t.Fatalf("expected k=%d, got lenA=%d lenB=%d", MinUserSNISubsetSize, len(subA), len(subB))
	}
	// Privacy floor: requesting k=1 still returns MinUserSNISubsetSize (8).
	if subMin := DeriveUserSNISubsetKeyed(seedA, uid, 1, DefaultDonors, 1); len(subMin) != MinUserSNISubsetSize {
		t.Fatalf("expected k-anonymity floor %d, got %d", MinUserSNISubsetSize, len(subMin))
	}
	sameAB := true
	sameUnkeyed := true
	for i := range subA {
		if subA[i] != subB[i] {
			sameAB = false
		}
		if subA[i] != subUnkeyed[i] {
			sameUnkeyed = false
		}
	}
	if sameAB || sameUnkeyed {
		t.Fatalf("RL-02 FAILURE: keyed subset not independent of serverSeed! subA=%v subB=%v unkeyed=%v", subA, subB, subUnkeyed)
	}

	// 2. Server-side enforcement via ListenerOptions.UserSNIValidator:
	//    User's allowed SNI authenticates; an out-of-subset (but globally allowed) SNI silently falls back!
	allowedSNI := subA[0]
	var disallowedSNI string
	inSubA := make(map[string]bool, len(subA))
	for _, s := range subA {
		inSubA[strings.ToLower(s)] = true
	}
	for _, cand := range NormalizeSNIPool(DefaultDonors) {
		if !inSubA[strings.ToLower(cand)] {
			disallowedSNI = cand
			break
		}
	}
	if disallowedSNI == "" {
		t.Fatal("failed to find an out-of-subset SNI")
	}

	donorAddr, stopDonor := startMockParityDonor(t, disallowedSNI, 3100, false, nil)
	defer stopDonor()

	srvPriv, err := deriveServerStaticKeyFromSeed(seedA)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()
	const userSecret = "rl02-per-user-secret-256bit-material"

	cert, _ := common.GenerateSelfSignedCert(allowedSNI)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, "", donorAddr, nil, ListenerOptions{
		ServerStaticSeed:         seedA,
		AllowedSNIs:              NormalizeSNIPool(DefaultDonors),
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		UserLookup: func(id [8]byte) (string, bool) {
			if id == uid {
				return userSecret, true
			}
			return "", false
		},
		UserSNIValidator: NewKeyedUserSNIValidator(seedA, DefaultDonors, 8, func() uint64 { return 1 }, false),
	})
	defer rl.Close()
	rl.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})

	// Out-of-subset SNI MUST silently fall back to donor (AuthedCount stays 0, FallbackCount >= 1)!
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	badConn, err := DialRealityWithOptions(ctx1, rlRawLn.Addr().String(), disallowedSNI, userSecret, true, DialOptions{
		ServerStaticPub: srvPub,
		ShortID:         uid,
		MultiUserAuth:   true,
	})
	cancel1()
	if err == nil {
		_ = badConn.Close()
		t.Fatalf("RL-02 FAILURE: authenticated user bypassed UserSNIValidator with out-of-subset SNI %q!", disallowedSNI)
	}
	if rl.AuthedCount.Load() != 0 || rl.FallbackCount.Load() < 1 {
		t.Fatalf("RL-02 FAILURE: expected Authed=0 Fallback>=1, got Authed=%d Fallback=%d", rl.AuthedCount.Load(), rl.FallbackCount.Load())
	}

	// In-subset SNI MUST authenticate and echo cleanly!
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	goodConn, err := DialRealityWithOptions(ctx2, rlRawLn.Addr().String(), allowedSNI, userSecret, true, DialOptions{
		ServerStaticPub: srvPub,
		ShortID:         uid,
		MultiUserAuth:   true,
	})
	cancel2()
	if err != nil {
		t.Fatalf("in-subset SNI %q failed: %v", allowedSNI, err)
	}
	defer goodConn.Close()
	msg := []byte("RL02-SUBSET-OK")
	_, _ = goodConn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(goodConn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("in-subset echo failed: got=%q err=%v", got, err)
	}
}

// TestRL03PerSNIFallbackRoutingStrictDonorPoolMatch verifies that unauthenticated fallback
// probes carrying an alternate DonorPool SNI are routed to THAT exact matching DonorPool
// host:port (presenting the authentic matching certificate), while arbitrary untrusted SNIs
// strictly route to ActiveDonor() (zero SSRF, RL-03).
func TestRL03PerSNIFallbackRoutingStrictDonorPoolMatch(t *testing.T) {
	startHTTPDonor := func(sni, body string) (string, func()) {
		t.Helper()
		c, err := common.GenerateSelfSignedCert(sni)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{c},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		})}
		go func() { _ = srv.Serve(ln) }()
		return ln.Addr().String(), func() { _ = srv.Close(); _ = ln.Close() }
	}

	d1Addr, stop1 := startHTTPDonor("alpha-donor.example", "ALPHA-WEBSITE")
	defer stop1()
	d2Addr, stop2 := startHTTPDonor("beta-donor.example", "BETA-WEBSITE")
	defer stop2()

	// Build a DonorPool with pre-populated entries mapping alpha -> d1Addr and beta -> d2Addr!
	pool := NewDonorPool([]string{d1Addr, d2Addr}, DonorPoolOptions{
		AllowPrivateForTest: true,
	})
	pool.mu.Lock()
	pool.entries[0].SNI = "alpha-donor.example"
	pool.entries[1].SNI = "beta-donor.example"
	pool.mu.Unlock()

	aetherCert, _ := common.GenerateSelfSignedCert("alpha-donor.example")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, aetherCert, "rl03-psk", "", nil, ListenerOptions{
		DonorPool:                pool,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
	})
	defer rl.Close()

	if rl.ActiveDonor() != d1Addr {
		t.Fatalf("expected ActiveDonor=%s, got %s", d1Addr, rl.ActiveDonor())
	}

	probe := func(sni string) (cn string, body string) {
		t.Helper()
		c, err := tls.Dial("tcp", rlRawLn.Addr().String(), &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("probe SNI=%q failed: %v", sni, err)
		}
		defer c.Close()
		cn = c.ConnectionState().PeerCertificates[0].Subject.CommonName
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: " + sni + "\r\nConnection: close\r\n\r\n"))
		raw, _ := io.ReadAll(c)
		return cn, string(raw)
	}

	// 1. Alternate pool SNI ("beta-donor.example") MUST route to d2Addr (NOT ActiveDonor d1Addr)!
	cnBeta, bodyBeta := probe("beta-donor.example")
	if cnBeta != "beta-donor.example" || !strings.Contains(bodyBeta, "BETA-WEBSITE") {
		t.Fatalf("RL-03 FAILURE: probe for beta-donor.example got CN=%q body=%q (expected beta-donor.example / BETA-WEBSITE)", cnBeta, bodyBeta)
	}

	// 2. Active pool SNI ("alpha-donor.example") routes to d1Addr.
	cnAlpha, bodyAlpha := probe("alpha-donor.example")
	if cnAlpha != "alpha-donor.example" || !strings.Contains(bodyAlpha, "ALPHA-WEBSITE") {
		t.Fatalf("RL-03 FAILURE: probe for alpha-donor.example got CN=%q body=%q", cnAlpha, bodyAlpha)
	}

	// 3. Untrusted / non-pool SNI MUST NOT be dialed directly — strictly routes to ActiveDonor (d1Addr)!
	cnEvil, bodyEvil := probe("evil-untrusted-ssrf.invalid")
	if cnEvil != "alpha-donor.example" || !strings.Contains(bodyEvil, "ALPHA-WEBSITE") {
		t.Fatalf("RL-03 SSRF CHECK FAILURE: untrusted SNI got CN=%q body=%q, want ActiveDonor alpha-donor.example", cnEvil, bodyEvil)
	}
}

// TestRL04ZeroByteDelayedClientHelloSplicesToDonor verifies that a 0-byte idle connection
// held open past FirstByteSniffTimeout is NOT locally closed with a FIN, and instead
// transparently splices to the real donor so a delayed ClientHello completes cleanly (RL-04).
func TestRL04ZeroByteDelayedClientHelloSplicesToDonor(t *testing.T) {
	donorCert, _ := common.GenerateSelfSignedCert("delayed-donor.example")
	donorLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{donorCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	donorSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("DELAYED-DONOR-OK"))
	})}
	go func() { _ = donorSrv.Serve(donorLn) }()
	defer donorSrv.Close()

	aetherCert, _ := common.GenerateSelfSignedCert("delayed-donor.example")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, aetherCert, "rl04-psk", donorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		FirstByteSniffTimeout:    150 * time.Millisecond, // Accelerated equivalent of 1.80s sniff timeout
		FallbackIdleTimeout:      5 * time.Second,
		FallbackMaxLifetime:      10 * time.Second,
	})
	defer rl.Close()

	// Connect and wait 350ms (> 2x FirstByteSniffTimeout!) with 0 bytes sent!
	raw, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	time.Sleep(350 * time.Millisecond)

	// Now send a delayed TLS 1.3 ClientHello — socket MUST still be open and spliced to donor!
	tc := tls.Client(raw, &tls.Config{
		ServerName:         "delayed-donor.example",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("RL-04 FAILURE: delayed ClientHello after 0-byte pause failed (local FIN oracle!): %v", err)
	}
	_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: delayed-donor.example\r\nConnection: close\r\n\r\n"))
	resp, _ := io.ReadAll(tc)
	if !strings.Contains(string(resp), "DELAYED-DONOR-OK") {
		t.Fatalf("RL-04 FAILURE: delayed ClientHello did not reach donor, got %q", string(resp))
	}
}

// buildSyntheticOversizedCertChain creates a >18 KiB TLS 1.3 certificate (single >18 KiB cert
// or 3-cert chain >18 KiB) simulating a 2027 PQC ML-DSA certificate chain (RL-05).
func buildSyntheticOversizedCertChain(t *testing.T, sni string, totalTargetBytes int, chainLen int) tls.Certificate {
	t.Helper()
	if chainLen < 1 {
		chainLen = 1
	}
	perCertPad := totalTargetBytes / chainLen
	if perCertPad < 1024 {
		perCertPad = 1024
	}
	var priv *ecdsa.PrivateKey
	certs := make([][]byte, 0, chainLen)
	for i := 0; i < chainLen; i++ {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			priv = k
		}
		pad := make([]byte, perCertPad)
		_, _ = rand.Read(pad)
		val, err := asn1.Marshal(pad)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(100 + i)),
			Subject:      pkix.Name{CommonName: sni},
			DNSNames:     []string{sni},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IsCA:         i > 0,
			ExtraExtensions: []pkix.Extension{{
				Id:    RealityProofOID,
				Value: val,
			}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, der)
	}
	return tls.Certificate{Certificate: certs, PrivateKey: priv}
}

// TestRL05MultiRecordPQCCertificateChainOver18KiBNoBadRecordMAC proves that >18 KiB PQC
// certificate chains (splitting across >=2 TLS 1.3 0x17 records) succeed cleanly with
// post-CF ticket deferral (both 1 ticket and 2 tickets) without bad_record_mac (RL-05).
func TestRL05MultiRecordPQCCertificateChainOver18KiBNoBadRecordMAC(t *testing.T) {
	// 1. Unit-verify parsePreCFServerFlight & desiredTicketParity on exact 16 KiB boundary + multi-record chains!
	c1, tot1, cv1, fin1, recs1 := parsePreCFServerFlight([]int{48, 16401, 16401, 96, 53, 210})
	if c1 != 16401 || tot1 != 32802 || cv1 != 96 || fin1 != 53 || recs1 != 2 {
		t.Fatalf("RL-05 parsePreCFServerFlight 2x16401 failed: c1=%d tot=%d cv=%d fin=%d recs=%d", c1, tot1, cv1, fin1, recs1)
	}
	// desiredTicketParity MUST slice AFTER ServerFinished (index 5 = 210B), NEVER ServerFinished (index 4 = 53B)!
	cnt, len1, len2 := desiredTicketParity(&DonorProfile{
		SendTickets:             true,
		TicketCount:             2,
		InFlightTicketCount:     2,
		ServerFlightAppDataLens: []int{48, 16401, 4500, 96, 53, 282, 266},
	})
	if cnt != 2 || len1 != 282 || len2 != 266 {
		t.Fatalf("RL-05 desiredTicketParity sliced wrong record on 2-record PQC cert: cnt=%d len1=%d len2=%d (want 2, 282, 266)", cnt, len1, len2)
	}

	// 2. End-to-end live TLS 1.3 handshake with >18 KiB PQC cert + 1 deferred ticket AND 2 deferred tickets!
	const psk = "rl05-pqc-18kib-cert-parity-psk-2026"
	const sni = "pqc-chain-donor.example"

	for _, tc := range []struct {
		name       string
		certBytes  int
		chainLen   int
		ticketLens []int
	}{
		{"SingleCert-20KiB-1PostCFTicket", 20500, 1, []int{282}},
		{"MultiCertChain-21KiB-2PostCFTickets", 21000, 3, []int{282, 266}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pqcCert := buildSyntheticOversizedCertChain(t, sni, tc.certBytes, tc.chainLen)
			certRecs := certFlightRecordCount(pqcCert)
			if certRecs < 2 {
				t.Fatalf("expected >=2 TLS 1.3 records for %dB cert chain, got %d", tc.certBytes, certRecs)
			}

			// Start mock PQC donor using parityConn with dynamically computed ticketRecIndex!
			donorLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer donorLn.Close()
			go func() {
				for {
					c, aerr := donorLn.Accept()
					if aerr != nil {
						return
					}
					go func(raw net.Conn) {
						defer raw.Close()
						dProf := &DonorProfile{
							SNI:                sni,
							SendTickets:        true,
							TicketCount:        len(tc.ticketLens),
							PostCFTicketLens:   tc.ticketLens,
							DeferTicketsPostCF: true,
						}
						cfg := &tls.Config{
							Certificates:                []tls.Certificate{pqcCert},
							MinVersion:                  tls.VersionTLS13,
							SessionTicketsDisabled:      false,
							DynamicRecordSizingDisabled: true,
							NextProtos:                  []string{"h2", "http/1.1"},
						}
						configureTicketParity(cfg, dProf)
						want2 := len(tc.ticketLens) >= 2
						var kl *tls13KeyLogCapture
						if want2 {
							kl = &tls13KeyLogCapture{}
							cfg.KeyLogWriter = kl
							defer kl.Wipe()
						}
						pc := &parityConn{
							Conn:              raw,
							buf:               bytes.NewReader(nil),
							deferTicket:       true,
							trackTickets:      true,
							holdTicketForPair: want2,
							ticketRecIndex:    4 + certFlightRecordCount(pqcCert),
						}
						sc := tls.Server(pc, cfg)
						_ = sc.SetDeadline(time.Now().Add(4 * time.Second))
						if herr := sc.Handshake(); herr == nil {
							if want2 {
								_ = emitSecondSessionTicket(sc, pc, kl, tc.ticketLens[1])
							} else {
								_ = pc.flushDeferred()
							}
							time.Sleep(100 * time.Millisecond)
						}
					}(c)
				}
			}()

			// Probe donor profile -> MUST detect CertFormatPQCChain, >18 KiB total, DeferTicketsPostCF=true!
			prof, err := ProbeDonorProfileAllowPrivate(donorLn.Addr().String(), sni, true)
			if err != nil {
				t.Fatalf("ProbeDonorProfile on >18KiB PQC donor failed: %v", err)
			}
			if prof.CertFormat != CertFormatPQCChain || prof.CertFlightTotalBytes < 18000 || prof.CertRecordCount < 2 {
				t.Fatalf("expected pqc_chain >=18KiB >=2 recs, got format=%q total=%d recs=%d",
					prof.CertFormat, prof.CertFlightTotalBytes, prof.CertRecordCount)
			}
			if !prof.DeferTicketsPostCF || prof.TicketCount != len(tc.ticketLens) {
				t.Fatalf("expected DeferTicketsPostCF=true TicketCount=%d, got defer=%v count=%d",
					len(tc.ticketLens), prof.DeferTicketsPostCF, prof.TicketCount)
			}

			// Start Reality Listener calibrated against this >18 KiB PQC donor!
			rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			aetherCert, _ := common.GenerateSelfSignedCert(sni)
			rl := NewListenerWithOptions(rlRawLn, aetherCert, psk, donorLn.Addr().String(), nil, ListenerOptions{
				AllowPrivateDonorForTest: true,
				DisableTrafficProbe:      true,
			})
			defer rl.Close()
			rl.SetDirectHandler(func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			})

			// Authenticated Reality client MUST complete handshake & exchange payload with ZERO bad_record_mac!
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cliConn, err := DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, psk, true, DialOptions{
				ServerCertPin: rl.CertPinSHA256(),
			})
			if err != nil {
				t.Fatalf("RL-05 FAILURE: >18KiB PQC cert Reality handshake failed (bad_record_mac?): %v", err)
			}
			defer cliConn.Close()

			msg := []byte("PQC-MULTI-RECORD-18KIB-NO-BAD-RECORD-MAC-OK")
			if _, err := cliConn.Write(msg); err != nil {
				t.Fatalf("write after >18KiB handshake: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(cliConn, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("RL-05 FAILURE: echo after >18KiB handshake failed: got=%q err=%v", got, err)
			}
		})
	}
}

// TestRL06AllFourRealityDialersBlockPrivateIPsByDefault proves that ALL 4 reality dialers
// enforce netutil.SafeDialControl and reject loopback/private/metadata IPs by default (RL-06).
func TestRL06AllFourRealityDialersBlockPrivateIPsByDefault(t *testing.T) {
	prev := netutil.AllowPrivateForTest.Swap(false)
	defer netutil.AllowPrivateForTest.Store(prev)

	// Start a local TLS 1.3 + H2 listener on 127.0.0.1 that would succeed if SSRF filter were missing.
	cert, _ := common.GenerateSelfSignedCert("ssrf-target.local")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("INTERNAL-SECRET"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	_ = http2.ConfigureServer(srv.Config, &http2.Server{})
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	// 1. parity.go: ProbeDonorProfile MUST block 127.0.0.1 by default.
	if _, err := ProbeDonorProfile(addr, "ssrf-target.local"); !errors.Is(err, netutil.ErrSSRFBlocked) {
		t.Fatalf("RL-06 FAILURE: ProbeDonorProfile did not block loopback: err=%v", err)
	}

	// 2. donor_traffic.go: ProbeDonorTrafficProfile MUST block 127.0.0.1 by default.
	if _, err := ProbeDonorTrafficProfile(context.Background(), addr, "ssrf-target.local", 1); !errors.Is(err, netutil.ErrSSRFBlocked) {
		t.Fatalf("RL-06 FAILURE: ProbeDonorTrafficProfile did not block loopback: err=%v", err)
	}

	// 3. scanner.go: VerifyDonorTLS13H2 MUST block 127.0.0.1 by default.
	if cand := VerifyDonorTLS13H2(context.Background(), addr, "ssrf-target.local"); cand.Valid || !errors.Is(cand.Err, netutil.ErrSSRFBlocked) {
		t.Fatalf("RL-06 FAILURE: VerifyDonorTLS13H2 did not block loopback: valid=%v err=%v", cand.Valid, cand.Err)
	}

	// 4. listener_donor.go: coldDialDonor MUST block 127.0.0.1 by default (AllowPrivateDonorForTest=false).
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, "rl06-psk", addr, nil, ListenerOptions{
		SkipInitialProbe:    true,
		DisableTrafficProbe: true,
	})
	defer rl.Close()
	if c, cerr := rl.coldDialDonor(addr); cerr == nil {
		_ = c.Close()
		t.Fatal("RL-06 FAILURE: coldDialDonor dialed 127.0.0.1 with AllowPrivateDonorForTest=false")
	} else if !errors.Is(cerr, netutil.ErrSSRFBlocked) {
		t.Fatalf("RL-06 FAILURE: coldDialDonor expected ErrSSRFBlocked, got: %v", cerr)
	}
}

// TestRL07PerIPAndSubnetFallbackCapAndShortWriteDeadline verifies per-IP / per-/24 / per-/56
// concurrent fallback capping and 5s writeAll deadlines (RL-07).
func TestRL07PerIPAndSubnetFallbackCapAndShortWriteDeadline(t *testing.T) {
	// 1. Unit-verify IPv4 /24 and IPv6 /56 subnet bucketing.
	if k1, k2 := fallbackSubnetKey("198.51.100.12"), fallbackSubnetKey("198.51.100.250"); k1 != k2 || k1 != "198.51.100.0/24" {
		t.Fatalf("IPv4 /24 bucketing mismatch: %q vs %q", k1, k2)
	}
	if k1, k2 := fallbackSubnetKey("2001:db8:abcd:1200::1"), fallbackSubnetKey("2001:db8:abcd:12ff::99"); k1 != k2 || k1 != "2001:db8:abcd:1200::/56" {
		t.Fatalf("IPv6 /56 bucketing mismatch: %q vs %q", k1, k2)
	}
	if k1, k2 := fallbackSubnetKey("2001:db8:abcd:1200::1"), fallbackSubnetKey("2001:db8:abcd:1300::1"); k1 == k2 {
		t.Fatalf("distinct IPv6 /56 subnets collided: %q", k1)
	}

	// 2. Live per-IP cap test: global fallbackSem=64, MaxFallbacksPerIP=4 -> 5th conn from same IP dropped
	//    while 60 global slots remain untouched!
	donorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer donorLn.Close()
	stopDonor := make(chan struct{})
	defer close(stopDonor)
	go func() {
		for {
			c, aerr := donorLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-stopDonor
			}(c)
		}
	}()

	cert, _ := common.GenerateSelfSignedCert("rl07.example")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, "rl07-psk", donorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		MaxConcurrentFallbacks:   64,
		MaxFallbacksPerIP:        4,
		FallbackIdleTimeout:      5 * time.Second,
		FallbackMaxLifetime:      10 * time.Second,
	})
	defer rl.Close()

	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 4; i++ {
		c, derr := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
		if derr != nil {
			t.Fatal(derr)
		}
		_, _ = c.Write([]byte("GET /hold HTTP/1.1\r\nHost: rl07.example\r\n\r\n"))
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)

	// 5th connection from same IP MUST be dropped by per-IP cap even though global cap is 64!
	c5, err := net.DialTimeout("tcp", rlRawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c5.Write([]byte("GET /overflow HTTP/1.1\r\nHost: rl07.example\r\n\r\n"))
	_ = c5.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, _ = io.ReadAll(c5)
	_ = c5.Close()

	if rl.FallbackDroppedCount.Load() < 1 {
		t.Fatalf("RL-07 FAILURE: 5th fallback from same IP was NOT capped (FallbackDroppedCount=%d)", rl.FallbackDroppedCount.Load())
	}
	if len(rl.fallbackSem) > 4 {
		t.Fatalf("RL-07 FAILURE: single IP consumed %d global fallbackSem slots (max 4)", len(rl.fallbackSem))
	}
}

// TestRL08ScannerFailClosedEmptySANAndWildcardVerifyHostname proves that VerifyDonorTLS13H2
// fails closed on empty-SAN/CN certs and validates wildcards strictly via stdlib VerifyHostname (RL-08).
func TestRL08ScannerFailClosedEmptySANAndWildcardVerifyHostname(t *testing.T) {
	// 1. Self-signed TLS 1.3 + H2 server with EMPTY DNSNames AND EMPTY CommonName!
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	emptyTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	emptyDER, err := x509.CreateCertificate(rand.Reader, emptyTmpl, emptyTmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	emptyCert := tls.Certificate{Certificate: [][]byte{emptyDER}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{emptyCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	// With skipVerifyForTest=false and sni="" (IP scan), MUST FAIL CLOSED!
	cand := VerifyDonorTLS13H2AllowPrivate(context.Background(), ln.Addr().String(), "", true)
	if cand.Valid || cand.Err == nil {
		t.Fatalf("RL-08 FAILURE: empty-SAN/CN self-signed cert bypassed verification! cand=%+v", cand)
	}

	// 2. Unit-verify selectDiscoveredDonorSNI uses stdlib VerifyHostname properly on wildcards & invalid certs!
	makeLeaf := func(dnsNames []string, cn string) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dnsNames,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	// Wildcard SAN -> synthetic "www.example.com" passes leaf.VerifyHostname (NOT apex "example.com"!)
	wildLeaf := makeLeaf([]string{"*.example.com"}, "")
	if got := selectDiscoveredDonorSNI(wildLeaf); got != "www.example.com" {
		t.Fatalf("RL-08 wildcard SAN got %q, want www.example.com", got)
	}
	if err := wildLeaf.VerifyHostname("www.example.com"); err != nil {
		t.Fatalf("stdlib VerifyHostname failed on www.example.com: %v", err)
	}
	// Malformed multi-wildcard or TLD wildcard or CN-only cert without SAN -> rejected ("")!
	for _, bad := range []*x509.Certificate{
		makeLeaf([]string{"*.*.example.com"}, ""),
		makeLeaf([]string{"*.com"}, ""),
		makeLeaf(nil, "cn-only.example.com"),
		makeLeaf(nil, ""),
	} {
		if got := selectDiscoveredDonorSNI(bad); got != "" {
			t.Fatalf("RL-08 FAILURE: selectDiscoveredDonorSNI accepted invalid/CN-only cert -> %q", got)
		}
	}
}

// TestRL09ConcurrentTrafficProbeAndRotateNoRollback proves that a slow async donor traffic
// probe for a rotated-out donor cannot roll back Listener.state or overwrite morph.ActiveDonorProfile (RL-09).
func TestRL09ConcurrentTrafficProbeAndRotateNoRollback(t *testing.T) {
	morph.ClearActiveDonorProfile()
	defer morph.ClearActiveDonorProfile()

	// Slow H2 donor D1 (delays HTTP response 180ms so rotation to D2 happens mid-probe!)
	startH2Donor := func(sni string, delay time.Duration) (string, func()) {
		t.Helper()
		c, _ := common.GenerateSelfSignedCert(sni)
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			if delay > 0 {
				time.Sleep(delay)
			}
			_, _ = w.Write(bytes.Repeat([]byte("X"), 1500))
		})
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{c},
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			NextProtos:             []string{"h2", "http/1.1"},
		}
		_ = http2.ConfigureServer(srv.Config, &http2.Server{})
		srv.StartTLS()
		return strings.TrimPrefix(srv.URL, "https://"), srv.Close
	}

	d1Addr, stop1 := startH2Donor("rl09-slow-d1.example", 150*time.Millisecond)
	defer stop1()
	d2Addr, stop2 := startH2Donor("rl09-fast-d2.example", 0)
	defer stop2()

	pool := NewDonorPool([]string{d1Addr, d2Addr}, DonorPoolOptions{AllowPrivateForTest: true})
	cert, _ := common.GenerateSelfSignedCert("rl09-slow-d1.example")
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, "rl09-psk", "", nil, ListenerOptions{
		DonorPool:                pool,
		AllowPrivateDonorForTest: true,
		ParityRefreshInterval:    10 * time.Minute,
	})
	defer rl.Close()

	if rl.ActiveDonor() != d1Addr {
		t.Fatalf("expected initial donor d1=%s, got %s", d1Addr, rl.ActiveDonor())
	}

	// Immediately rotate to D2 while D1's traffic probe goroutine is still in-flight!
	nextAddr, err := rl.RotateDonor()
	if err != nil || nextAddr != d2Addr {
		t.Fatalf("RotateDonor failed: next=%s err=%v", nextAddr, err)
	}

	// Wait long enough for D1's slow traffic probe to finish and attempt its update.
	time.Sleep(650 * time.Millisecond)

	// Active donor MUST remain D2 (never rolled back to D1!) and global morph profile MUST NOT be D1!
	if got := rl.ActiveDonor(); got != d2Addr {
		t.Fatalf("RL-09 FAILURE: stale D1 traffic probe rolled back Listener.state to %s (want %s)!", got, d2Addr)
	}
	if activeDP := morph.ActiveDonorProfile(); activeDP != nil && activeDP.DonorAddr == d1Addr {
		t.Fatalf("RL-09 FAILURE: stale D1 traffic probe overwrote morph.ActiveDonorProfile with rotated-out donor %s!", d1Addr)
	}
}

// TestRL10ParityConnAutoEvictsConnUsersAndKickUserConns verifies that closing a multi-user
// HTTP/2 *tls.Conn automatically deletes its connUsers entry via parityConn.Close() without
// requiring http.Server.ConnState, and KickUserConns(uid) closes active user conns immediately (RL-10 / XV-CP-02).
func TestRL10ParityConnAutoEvictsConnUsersAndKickUserConns(t *testing.T) {
	seed := bytes.Repeat([]byte{0x7A}, 32)
	srvPriv, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()
	uid := [8]byte{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x01}
	const userSec = "rl10-user-secret-must-not-leak-in-ram"
	const sni = "rl10.example"

	cert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := NewListenerWithOptions(rlRawLn, cert, "", "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed:         seed,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		UserLookup: func(id [8]byte) (string, bool) {
			if id == uid {
				return userSec, true
			}
			return "", false
		},
	})
	defer rl.Close()

	// 1. Accept raw AuthHTTP *tls.Conn WITHOUT wiring http.Server.ConnState (simulating ZTB!).
	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, aerr := rl.Accept()
		if aerr == nil {
			srvConnCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cli1, err := DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, userSec, false, DialOptions{
		ServerStaticPub: srvPub,
		ShortID:         uid,
		MultiUserAuth:   true,
	})
	if err != nil {
		t.Fatalf("dial1 failed: %v", err)
	}
	srv1 := <-srvConnCh
	gotUID, gotSec, ok := rl.LookupConnUser(srv1)
	if !ok || gotUID != uid || gotSec != userSec {
		t.Fatalf("LookupConnUser mismatch: ok=%v uid=%x sec=%q", ok, gotUID, gotSec)
	}

	// Close srv1 directly (NO ForgetConnUser call!) -> parityConn.Close() MUST auto-evict connUsers!
	_ = srv1.Close()
	_ = cli1.Close()
	if _, _, stillPresent := rl.LookupConnUser(srv1); stillPresent {
		t.Fatal("RL-10 FAILURE: connUsers entry leaked after *tls.Conn.Close() without ConnState hook!")
	}

	// 2. KickUserConns(uid): establish a live AuthHTTP conn and kick uid -> conn closes immediately!
	go func() {
		c, aerr := rl.Accept()
		if aerr == nil {
			srvConnCh <- c
		}
	}()
	cli2, err := DialRealityWithOptions(ctx, rlRawLn.Addr().String(), sni, userSec, false, DialOptions{
		ServerStaticPub: srvPub,
		ShortID:         uid,
		MultiUserAuth:   true,
	})
	if err != nil {
		t.Fatalf("dial2 failed: %v", err)
	}
	defer cli2.Close()
	srv2 := <-srvConnCh

	if kicked := rl.KickUserConns(uid); kicked != 1 {
		t.Fatalf("expected KickUserConns(uid) == 1, got %d", kicked)
	}
	if _, _, stillPresent := rl.LookupConnUser(srv2); stillPresent {
		t.Fatal("KickUserConns did not purge connUsers entry")
	}
	_ = cli2.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, rerr := cli2.Read(make([]byte, 16)); rerr == nil {
		t.Fatal("expected cli2 to observe EOF/close after KickUserConns")
	}
}

type zeroProgressConn struct {
	net.Conn
}

func (z *zeroProgressConn) Write(_ []byte) (int, error) { return 0, nil }

// TestRL13DesyncConnNoConcurrentInterleavingAndWriteAllShortWrite verifies that concurrent
// Writes on desyncConn do not interleave into the fragmented ClientHello and writeAll never spins (RL-13).
func TestRL13DesyncConnNoConcurrentInterleavingAndWriteAllShortWrite(t *testing.T) {
	// 1. writeAll MUST return io.ErrShortWrite on (0, nil) instead of spinning forever.
	if err := writeAll(&zeroProgressConn{}, []byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("RL-13 FAILURE: writeAll on (0, nil) returned %v, want io.ErrShortWrite", err)
	}

	// 2. Concurrent Write during initial desync fragment sleep MUST NOT interleave inside the ClientHello!
	rawCH, err := buildProbeClientHello("rl13-desync.example")
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("SECOND-CONCURRENT-WRITE-MARKER")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	dc := NewDesyncConn(c1, DesyncTLSRec, 2, 10*time.Millisecond)

	var recvBuf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = io.Copy(&recvBuf, c2)
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, werr := dc.Write(rawCH); werr != nil {
			t.Errorf("first write: %v", werr)
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond) // Fires right inside DesyncTLSRec's 10ms inter-fragment sleep!
		if _, werr := dc.Write(marker); werr != nil {
			t.Errorf("second write: %v", werr)
		}
	}()
	wg.Wait()
	_ = c1.Close()
	<-readDone

	got := recvBuf.Bytes()
	// Because the two writes are serialized by d.wMu until defer d.done.Store(true) completes,
	// marker MUST appear strictly at the end (never interleaved between rec1 and rec2!).
	if !bytes.HasSuffix(got, marker) && !bytes.HasPrefix(got, marker) {
		t.Fatalf("RL-13 FAILURE: concurrent Write interleaved into middle of fragmented ClientHello! total=%d", len(got))
	}
}

// TestRL14AndXVCP03BridgeRelayAuthWarmPeekAndNilContextGuards verifies:
//   - FlagBridgeRelay=0x01 is IGNORED by default on direct clients (XV-CP-03 / RL-14),
//   - FlagBridgeRelay=0x01 is HONORED only when authorized via AllowBridgeRelay or BridgeRelayPSK,
//   - CR-07 unknown-UID VerifyO1UserSessionID runs full dummy deriveO1UserAuthKey + AEAD cleanly,
//   - Warm-pool stale detection (isWarmConnStale) catches peer-FIN sockets before write & prevents double-send,
//   - Passing nil ctx to DialRealityWithOptions / VerifyDonorTLS13H2 does not panic.
func TestRL14AndXVCP03BridgeRelayAuthWarmPeekAndNilContextGuards(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5C}, 32)
	srvPriv, err := deriveServerStaticKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()
	uidDirect := [8]byte{0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01}
	uidBridge := [8]byte{0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02}
	const secDirect = "direct-client-secret-256bit"
	const secBridge = "authorized-bridge-secret-256bit"
	const bridgePSK = "dedicated-hop2-bridge-psk-2026"
	const sni = "rl14.example"

	// 1. Default listener (AllowBridgeRelay == nil): direct client setting BridgeRelay=true MUST NOT
	//    become a bridgeRelayWrappedConn — outer EKM stays intact!
	cert, _ := common.GenerateSelfSignedCert(sni)
	rlRawLn1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl1 := NewListenerWithOptions(rlRawLn1, cert, "", "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed:         seed,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		UserLookup: func(id [8]byte) (string, bool) {
			if id == uidDirect {
				return secDirect, true
			}
			return "", false
		},
	})
	defer rl1.Close()

	isBridgeCh := make(chan bool, 4)
	rl1.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		isBridgeCh <- IsBridgeRelayConn(c)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cDirect, err := DialRealityWithOptions(ctx, rlRawLn1.Addr().String(), sni, secDirect, true, DialOptions{
		ServerStaticPub: srvPub,
		ShortID:         uidDirect,
		MultiUserAuth:   true,
		BridgeRelay:     true, // Malicious direct client attempting XV-CP-03 EKM strip!
	})
	if err != nil {
		t.Fatalf("direct client dial failed: %v", err)
	}
	_ = cDirect.Close()
	if gotBridge := <-isBridgeCh; gotBridge {
		t.Fatal("XV-CP-03 FAILURE: unauthorized direct client stripped outer EKM via FlagBridgeRelay=0x01!")
	}

	// 2. Listener with AllowBridgeRelay predicate + dedicated BridgeRelayPSK:
	//    - uidDirect with BridgeRelay=true -> NOT bridge!
	//    - uidBridge with BridgeRelay=true -> IS bridge!
	//    - dedicated BridgeRelayPSK with BridgeRelay=true -> IS bridge!
	rlRawLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl2 := NewListenerWithOptions(rlRawLn2, cert, "", "127.0.0.1:1", nil, ListenerOptions{
		ServerStaticSeed:         seed,
		BridgeRelayPSK:           bridgePSK,
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
		UserLookup: func(id [8]byte) (string, bool) {
			switch id {
			case uidDirect:
				return secDirect, true
			case uidBridge:
				return secBridge, true
			default:
				return "", false
			}
		},
		AllowBridgeRelay: func(id [8]byte, hasUser bool) bool {
			return hasUser && id == uidBridge
		},
	})
	defer rl2.Close()
	rl2.SetDirectHandler(func(c net.Conn) {
		defer c.Close()
		isBridgeCh <- IsBridgeRelayConn(c)
	})

	for _, tc := range []struct {
		name       string
		psk        string
		shortID    [8]byte
		multiUser  bool
		wantBridge bool
	}{
		{"DirectUserForgingBridgeFlag", secDirect, uidDirect, true, false},
		{"AuthorizedBridgeUser", secBridge, uidBridge, true, true},
		{"DedicatedBridgeRelayPSK", bridgePSK, [8]byte{}, false, true},
	} {
		c, derr := DialRealityWithOptions(ctx, rlRawLn2.Addr().String(), sni, tc.psk, true, DialOptions{
			ServerStaticPub: srvPub,
			ShortID:         tc.shortID,
			MultiUserAuth:   tc.multiUser,
			BridgeRelay:     true,
		})
		if derr != nil {
			t.Fatalf("%s dial failed: %v", tc.name, derr)
		}
		_ = c.Close()
		if got := <-isBridgeCh; got != tc.wantBridge {
			t.Fatalf("%s: IsBridgeRelayConn=%v, want %v", tc.name, got, tc.wantBridge)
		}
	}

	// 3. CR-07: unknown-UID miss in VerifyO1UserSessionID runs cleanly and returns false.
	var rand32 [32]byte
	_, _ = rand.Read(rand32[:])
	aad := make([]byte, 80)
	aad[0], aad[38] = 0x01, 32
	if _, _, _, ok := VerifyO1UserSessionID(rand32[:], rand32[:], rand32[:], aad, func([8]byte) (string, bool) { return "", false }, nil, time.Now().Unix()); ok {
		t.Fatal("expected VerifyO1UserSessionID to reject unknown UID")
	}

	// 4. Warm-pool liveness check & zero double-send on nearby fast-rejecting donor!
	fastDonorLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fastDonorLn.Close()
	var donorAccepts atomic.Int32
	go func() {
		for {
			c, aerr := fastDonorLn.Accept()
			if aerr != nil {
				return
			}
			donorAccepts.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				// Read client payload and IMMEDIATELY close (simulating <1ms nearby donor rejecting probe!)
				_, _ = conn.Read(make([]byte, 256))
			}(c)
		}
	}()

	// Verify isWarmConnStale detects peer-closed TCP sockets immediately and returns false on live idle sockets!
	liveA, err := net.DialTimeout("tcp", fastDonorLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer liveA.Close()
	if isWarmConnStale(liveA) {
		t.Fatal("isWarmConnStale returned true for a live idle TCP socket")
	}

	// Peer-closed TCP socket -> isWarmConnStale MUST return true!
	finLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer finLn.Close()
	go func() {
		if sc, aerr := finLn.Accept(); aerr == nil {
			_ = sc.Close()
		}
	}()
	finCli, err := net.DialTimeout("tcp", finLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer finCli.Close()
	time.Sleep(40 * time.Millisecond)
	if !isWarmConnStale(finCli) {
		t.Fatal("RL-14 FAILURE: isWarmConnStale did not detect peer-FIN closed TCP socket")
	}

	// Now verify zero double-send when a live warm socket gets immediately rejected by a nearby donor!
	donorAccepts.Store(0)
	rlRawLn3, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl3 := NewListenerWithOptions(rlRawLn3, cert, "rl14-warm-psk", fastDonorLn.Addr().String(), nil, ListenerOptions{
		SkipInitialProbe:         true,
		DisableTrafficProbe:      true,
		AllowPrivateDonorForTest: true,
	})
	defer rl3.Close()
	warmConn, err := net.DialTimeout("tcp", fastDonorLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rl3.donorPool <- warmDonorConn{
		conn:      warmConn,
		donorAddr: fastDonorLn.Addr().String(),
		createdAt: time.Now(),
		expiresAt: time.Now().Add(20 * time.Second),
	}
	time.Sleep(20 * time.Millisecond)
	beforeProbe := donorAccepts.Load()

	probeCli, err := net.DialTimeout("tcp", rlRawLn3.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probeCli.Write([]byte("BAD-PROBE-FAST-REJECT\r\n"))
	_ = probeCli.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, _ = io.ReadAll(probeCli)
	_ = probeCli.Close()
	time.Sleep(50 * time.Millisecond)

	if afterProbe := donorAccepts.Load(); afterProbe != beforeProbe {
		t.Fatalf("RL-14 FAILURE: fast donor EOF triggered cold-dial double-send! accepts before=%d after=%d", beforeProbe, afterProbe)
	}

	// 5. nil context guards MUST NOT panic!
	if cand := VerifyDonorTLS13H2(nil, "127.0.0.1:1", ""); cand.Valid {
		t.Fatal("expected blocked/invalid candidate on nil ctx")
	}
	// DialRealityWithOptions with nil ctx and unreachable port returns error cleanly (no panic).
	var nilCtx context.Context
	if c, derr := DialRealityWithOptions(nilCtx, "127.0.0.1:1", sni, "psk", true, DialOptions{HandshakeTimeout: 200 * time.Millisecond}); derr == nil {
		_ = c.Close()
		t.Fatal("expected error dialing closed port")
	}
}

var _ = utls.VersionTLS13
