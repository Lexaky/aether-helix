package stegoboot

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"net/netip"
	"strings"
	"testing"
)

func TestGrammarValidationAndNonUniformity(t *testing.T) {
	for _, lang := range []LangProfile{LangRussian, LangEnglish} {
		g, err := NewDefaultGrammar(lang)
		if err != nil {
			t.Fatalf("NewDefaultGrammar(%v): %v", lang, err)
		}
		if err := g.Validate(); err != nil {
			t.Fatalf("Validate(%v): %v", lang, err)
		}
		maxH := math.Log2(float64(len(g.Templates)))
		if g.TemplateDist.Entropy() >= maxH-0.05 {
			t.Fatalf("grammar %v template distribution should be realistically non-uniform: H=%.4f max=%.4f",
				lang, g.TemplateDist.Entropy(), maxH)
		}
		expBPT := g.ExpectedBitsPerToken()
		if expBPT < 2.5 || expBPT > 4.5 {
			t.Fatalf("grammar %v unexpected expected bits/token: %.4f", lang, expBPT)
		}
		t.Logf("Grammar[%s]: templates=%d templateH=%.3f bits, expected H(T|S)=%.3f bits/token",
			lang, len(g.Templates), g.TemplateDist.Entropy(), expBPT)
	}
}

func TestAetherV6BootstrapRoundTripRussianAndEnglish(t *testing.T) {
	stegoKey := sha256.Sum256([]byte("aether-v6-stegoboot-shared-bootstrap-key"))
	psk := sha256.Sum256([]byte("aether-v6-server-psk-material"))
	mcEliecePubHash := sha256.Sum256([]byte("aether-n2-classic-mceliece-348864-public-key-bytes"))

	cfg := BootstrapConfig{
		Version:            6,
		ServerAddr:         netip.MustParseAddr("2001:db8:ae74:1:a8cd:1234:5678:9abc"),
		Port:               443,
		CarrierFlags:       0x07, // MASQUE + AnyTLS + Reality
		PSK:                psk,
		McEliecePubKeyHash: mcEliecePubHash,
		Metadata:           []byte("sni=cdn.example.org;epoch=42;watm=v2"),
	}
	payload, err := cfg.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(payload) < 64 || len(payload) > 256 {
		t.Fatalf("expected bootstrap payload in 64..256B, got %dB", len(payload))
	}

	for _, lang := range []LangProfile{LangRussian, LangEnglish} {
		t.Run(lang.String(), func(t *testing.T) {
			g, err := NewDefaultGrammar(lang)
			if err != nil {
				t.Fatalf("NewDefaultGrammar: %v", err)
			}
			codec, err := NewCodec(g, stegoKey[:])
			if err != nil {
				t.Fatalf("NewCodec: %v", err)
			}

			coverText, est, err := codec.Encode(payload)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			recovered, dst, err := codec.Decode(coverText)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !bytes.Equal(recovered, payload) {
				t.Fatalf("bit-exact mismatch: recovered %dB != original %dB", len(recovered), len(payload))
			}

			var decodedCfg BootstrapConfig
			if err := decodedCfg.UnmarshalBinary(recovered); err != nil {
				t.Fatalf("UnmarshalBinary: %v", err)
			}
			if decodedCfg.Version != cfg.Version ||
				decodedCfg.ServerAddr != cfg.ServerAddr ||
				decodedCfg.Port != cfg.Port ||
				decodedCfg.CarrierFlags != cfg.CarrierFlags ||
				decodedCfg.PSK != cfg.PSK ||
				decodedCfg.McEliecePubKeyHash != cfg.McEliecePubKeyHash ||
				!bytes.Equal(decodedCfg.Metadata, cfg.Metadata) {
				t.Fatalf("decoded BootstrapConfig mismatch:\ngot:  %+v\nwant: %+v", decodedCfg, cfg)
			}

			if est.ExactCodecKL > 1e-12 {
				t.Fatalf("exact finite-precision codec KL too high: %e", est.ExactCodecKL)
			}

			// Wrong key must fail authentication tag verification.
			wrongKey := stegoKey
			wrongKey[0] ^= 0xFF
			wrongCodec, _ := NewCodec(g, wrongKey[:])
			if _, _, err := wrongCodec.Decode(coverText); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("expected ErrAuthFailed with wrong key, got %v", err)
			}

			// Swapping two sentences in coverText must fail MAC authentication.
			sents := strings.Split(coverText, ". ")
			if len(sents) >= 2 {
				sents[0], sents[1] = sents[1], sents[0]
				tampered := strings.Join(sents, ". ")
				if _, _, err := codec.Decode(tampered); err == nil {
					t.Fatalf("expected error decoding tampered cover text")
				}
			}

			preview := coverText
			runes := []rune(preview)
			if len(runes) > 150 {
				preview = string(runes[:150]) + "..."
			}
			t.Logf("[%s] payload=%dB -> %d sentences, %d tokens, decodedBits=%d, bits/token=%.3f (model H=%.3f, util=%.2f%%), exactKL=%.3e\n  sample: %s",
				lang, len(payload), est.SentenceCount, est.TokenCount, dst.DecodedBits,
				est.BitsPerToken, est.ModelEntropyPerToken, est.EntropyUtilization*100, est.ExactCodecKL, preview)
		})
	}
}

func TestArbitraryPayloads64To256BytesBitExact(t *testing.T) {
	key := sha256.Sum256([]byte("stegoboot-arbitrary-payload-test-key"))

	sizes := []int{64, 96, 128, 192, 256}
	payloads := make([][]byte, 0, len(sizes)+2)
	// Edge patterns: all-zeros 64B and all-0xFF 64B.
	payloads = append(payloads, make([]byte, 64))
	allFF := bytes.Repeat([]byte{0xFF}, 64)
	payloads = append(payloads, allFF)

	for _, sz := range sizes {
		buf := make([]byte, sz)
		if _, err := rand.Read(buf); err != nil {
			t.Fatalf("rand.Read(%d): %v", sz, err)
		}
		payloads = append(payloads, buf)
	}

	for _, lang := range []LangProfile{LangRussian, LangEnglish} {
		g, err := NewDefaultGrammar(lang)
		if err != nil {
			t.Fatalf("NewDefaultGrammar(%v): %v", lang, err)
		}
		codec, err := NewCodec(g, key[:])
		if err != nil {
			t.Fatalf("NewCodec: %v", err)
		}

		for idx, p := range payloads {
			cover, _, err := codec.Encode(p)
			if err != nil {
				t.Fatalf("lang=%v case=%d len=%d Encode: %v", lang, idx, len(p), err)
			}
			got, _, err := codec.Decode(cover)
			if err != nil {
				t.Fatalf("lang=%v case=%d len=%d Decode: %v", lang, idx, len(p), err)
			}
			if !bytes.Equal(got, p) {
				t.Fatalf("lang=%v case=%d len=%d bit-exact recovery failed", lang, idx, len(p))
			}
		}
	}
}

func TestEmpiricalKLDivergenceAndEntropyEfficiency(t *testing.T) {
	key := sha256.Sum256([]byte("stegoboot-kl-divergence-eval-key"))

	// Build a deterministic 400-message corpus of 96-byte payloads (~90k cover tokens).
	const numSamples = 400
	const payloadSize = 96
	payloads := make([][]byte, numSamples)
	for i := 0; i < numSamples; i++ {
		buf := make([]byte, payloadSize)
		for off := 0; off < payloadSize; off += 32 {
			h := sha256.Sum256([]byte{byte(i >> 8), byte(i), byte(off)})
			copy(buf[off:], h[:])
		}
		payloads[i] = buf
	}

	for _, lang := range []LangProfile{LangRussian, LangEnglish} {
		g, err := NewDefaultGrammar(lang)
		if err != nil {
			t.Fatalf("NewDefaultGrammar(%v): %v", lang, err)
		}
		codec, err := NewCodec(g, key[:])
		if err != nil {
			t.Fatalf("NewCodec: %v", err)
		}

		metrics, err := MeasureCorpus(codec, payloads)
		if err != nil {
			t.Fatalf("MeasureCorpus(%v): %v", lang, err)
		}

		if metrics.ExactCodecKL > 1e-12 {
			t.Fatalf("[%s] ExactCodecKL = %e, want <= 1e-12", lang, metrics.ExactCodecKL)
		}
		if metrics.EmpiricalKL > 0.02 {
			t.Fatalf("[%s] EmpiricalKL = %.6f bits/token, want <= 0.02", lang, metrics.EmpiricalKL)
		}
		if metrics.EntropyEfficiency < 0.96 {
			t.Fatalf("[%s] EntropyEfficiency = %.4f, want >= 0.96", lang, metrics.EntropyEfficiency)
		}
		t.Logf("[%s] Corpus(%d msgs, %d tokens): bits/token=%.4f, modelH=%.4f, efficiency=%.2f%%, exactCodecKL=%.3e, empiricalKL=%.6f bits/tok, TVD=%.5f",
			lang, metrics.Samples, metrics.TotalTokens, metrics.AvgBitsPerToken, metrics.AvgModelEntropy,
			metrics.EntropyEfficiency*100, metrics.ExactCodecKL, metrics.EmpiricalKL, metrics.TotalVariationDistance)
	}
}

func TestWrongKeyNeverReturnsTruncatedAndValidTruncatedDetected(t *testing.T) {
	// AUD-30 regression proof: across 128 distinct wrong keys, Decode MUST deterministically
	// return ErrAuthFailed (never ErrTruncatedCover); with the right key, genuine cover truncation
	// MUST still return ErrTruncatedCover.
	key := sha256.Sum256([]byte("stegoboot-aud30-auth-before-len-key"))
	payload := make([]byte, 128)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	for _, lang := range []LangProfile{LangRussian, LangEnglish} {
		g, err := NewDefaultGrammar(lang)
		if err != nil {
			t.Fatalf("NewDefaultGrammar(%v): %v", lang, err)
		}
		codec, err := NewCodec(g, key[:])
		if err != nil {
			t.Fatalf("NewCodec: %v", err)
		}
		cover, _, err := codec.Encode(payload)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}

		for i := 1; i <= 128; i++ {
			wrong := key
			wrong[i%len(wrong)] ^= byte(i)
			wrongCodec, _ := NewCodec(g, wrong[:])
			if _, _, err := wrongCodec.Decode(cover); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("lang=%v iter=%d: wrong key returned %v, want ErrAuthFailed", lang, i, err)
			}
		}

		// Truncate a valid cover text by dropping the last sentence -> authenticated header succeeds,
		// then length check accurately reports ErrTruncatedCover.
		sents := strings.Split(cover, ". ")
		if len(sents) >= 3 {
			trunc := strings.Join(sents[:len(sents)-1], ". ")
			if !strings.HasSuffix(trunc, ".") {
				trunc += "."
			}
			if _, _, err := codec.Decode(trunc); !errors.Is(err, ErrTruncatedCover) {
				t.Fatalf("lang=%v: truncated valid cover returned %v, want ErrTruncatedCover", lang, err)
			}
		}
	}
}
