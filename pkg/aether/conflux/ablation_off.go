//go:build !ablation

package conflux

func ablationDisableMaybenot() bool { return false }
func ablationReducedACKs() bool     { return false }
func ablationCoalesceEarly() bool   { return false }
