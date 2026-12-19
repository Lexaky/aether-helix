package stegoboot

import (
	"fmt"
	"math"
)

// CorpusMetrics summarizes empirical KL divergence, total variation distance, and
// entropy efficiency measured across a batch of steganographically encoded cover texts.
type CorpusMetrics struct {
	Samples                int
	TotalTokens            int
	TotalSentences         int
	TotalPayloadBits       int
	TotalCapacityBits      int
	AvgBitsPerToken        float64
	AvgModelEntropy        float64
	EntropyEfficiency      float64
	ExactCodecKL           float64 // Analytical finite-precision D_KL(Q_codec || P)
	EmpiricalKL            float64 // Weighted average empirical D_KL(Q_hat || P) across all states
	MaxStateEmpiricalKL    float64
	TotalVariationDistance float64 // Weighted average TVD(Q_hat, P) across all states
}

// MeasureCorpus encodes a corpus of binary payloads and computes both exact codec
// KL-divergence and empirical token-distribution KL-divergence against the true grammar P.
func MeasureCorpus(codec *Codec, payloads [][]byte) (CorpusMetrics, error) {
	if len(payloads) == 0 {
		return CorpusMetrics{}, fmt.Errorf("stegoboot: empty payload corpus")
	}

	type stateStats struct {
		dist   *Distribution
		counts []int
		total  int
	}
	states := make(map[string]*stateStats)

	var m CorpusMetrics
	var weightedExactKL float64
	var weightedModelH float64

	for _, payload := range payloads {
		cover, est, err := codec.Encode(payload)
		if err != nil {
			return CorpusMetrics{}, err
		}
		choices, _, err := codec.Grammar().Parse(cover)
		if err != nil {
			return CorpusMetrics{}, err
		}

		m.Samples++
		m.TotalTokens += est.TokenCount
		m.TotalSentences += est.SentenceCount
		m.TotalPayloadBits += len(payload) * 8
		m.TotalCapacityBits += est.DecodedCapacityBits
		weightedExactKL += est.ExactCodecKL * float64(est.TokenCount)
		weightedModelH += est.ModelEntropyPerToken * float64(est.TokenCount)

		for _, ch := range choices {
			ss, ok := states[ch.StateID]
			if !ok {
				ss = &stateStats{
					dist:   ch.Dist,
					counts: make([]int, len(ch.Dist.Weights)),
				}
				states[ch.StateID] = ss
			}
			ss.counts[ch.Index]++
			ss.total++
		}
	}

	if m.TotalTokens > 0 {
		m.AvgBitsPerToken = float64(m.TotalCapacityBits) / float64(m.TotalTokens)
		m.AvgModelEntropy = weightedModelH / float64(m.TotalTokens)
		m.ExactCodecKL = weightedExactKL / float64(m.TotalTokens)
		if m.AvgModelEntropy > 0 {
			m.EntropyEfficiency = m.AvgBitsPerToken / m.AvgModelEntropy
		}
	}

	// Compute weighted average empirical D_KL(Q_hat || P) and TVD across visited states.
	var totalWeight float64
	for _, ss := range states {
		if ss.total == 0 {
			continue
		}
		var kl, tvd float64
		for i := range ss.counts {
			p := ss.dist.Prob(i)
			q := float64(ss.counts[i]) / float64(ss.total)
			tvd += 0.5 * math.Abs(q-p)
			if q > 0 && p > 0 {
				kl += q * math.Log2(q/p)
			}
		}
		if kl < 0 {
			kl = 0
		}
		if kl > m.MaxStateEmpiricalKL {
			m.MaxStateEmpiricalKL = kl
		}
		w := float64(ss.total)
		m.EmpiricalKL += w * kl
		m.TotalVariationDistance += w * tvd
		totalWeight += w
	}
	if totalWeight > 0 {
		m.EmpiricalKL /= totalWeight
		m.TotalVariationDistance /= totalWeight
	}

	return m, nil
}
