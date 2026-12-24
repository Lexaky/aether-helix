//go:build !ablation

package morph

const (
	SACModeTrained  = 0
	SACModeConstant = 1
	SACModeRandom   = 2
)

func ablationMorphOff() bool { return false }
func ablationCoverOff() bool { return false }
func ablationEarlyOff() bool { return false }
func ablationSACMode() int   { return SACModeTrained }
