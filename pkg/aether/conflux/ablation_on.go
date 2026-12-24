//go:build ablation

package conflux

import "sync/atomic"

var (
	ablDisableMaybenot atomic.Bool
	ablReducedACKs     atomic.Bool
	ablCoalesceEarly   atomic.Bool
)

// SetAblation toggles build-tag-only Conflux ablation switches for B1/B2 experiments.
func SetAblation(disableMaybenot, reducedACKs, coalesceEarly bool) {
	ablDisableMaybenot.Store(disableMaybenot)
	ablReducedACKs.Store(reducedACKs)
	ablCoalesceEarly.Store(coalesceEarly)
}

func ablationDisableMaybenot() bool { return ablDisableMaybenot.Load() }
func ablationReducedACKs() bool     { return ablReducedACKs.Load() }
func ablationCoalesceEarly() bool   { return ablCoalesceEarly.Load() }
