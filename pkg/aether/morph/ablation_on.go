//go:build ablation

package morph

import "sync/atomic"

const (
	SACModeTrained  = 0
	SACModeConstant = 1
	SACModeRandom   = 2
)

var (
	ablMorphOff atomic.Bool
	ablCoverOff atomic.Bool
	ablEarlyOff atomic.Bool
	ablSACMode  atomic.Int32
)

// SetAblation toggles build-tag-only component ablation switches for B1/B4 experiments.
func SetAblation(morphOff, coverOff, earlyOff bool, sacMode int) {
	ablMorphOff.Store(morphOff)
	ablCoverOff.Store(coverOff)
	ablEarlyOff.Store(earlyOff)
	ablSACMode.Store(int32(sacMode))
}

func ablationMorphOff() bool { return ablMorphOff.Load() }
func ablationCoverOff() bool { return ablCoverOff.Load() }
func ablationEarlyOff() bool { return ablEarlyOff.Load() }
func ablationSACMode() int   { return int(ablSACMode.Load()) }
