//go:build ablation

package main

import (
	"proto-lab/pkg/aether/conflux"
	"proto-lab/pkg/aether/morph"
)

func applyAblationArm(arm string) bool {
	// Reset everything cleanly before applying one isolated change.
	morph.SetAblation(false, false, false, morph.SACModeTrained)
	conflux.SetAblation(false, false, false)

	switch arm {
	case "balanced":
		return true
	case "morph_off":
		morph.SetAblation(true, false, false, morph.SACModeTrained)
		return true
	case "sac_const":
		morph.SetAblation(false, false, false, morph.SACModeConstant)
		return true
	case "sac_rand":
		morph.SetAblation(false, false, false, morph.SACModeRandom)
		return true
	case "cover_off":
		morph.SetAblation(false, true, false, morph.SACModeTrained)
		conflux.SetAblation(true, false, false)
		return true
	case "early_off":
		morph.SetAblation(false, false, true, morph.SACModeTrained)
		return true
	case "b2_ack_reduced":
		morph.SetAblation(false, true, false, morph.SACModeConstant)
		conflux.SetAblation(true, true, true)
		return true
	case "b2_ack_plus_morph_off":
		morph.SetAblation(true, true, true, morph.SACModeConstant)
		conflux.SetAblation(true, true, true)
		return true
	default:
		return false
	}
}

func pairedAblationArms() []string {
	return []string{
		"balanced",
		"morph_off",
		"sac_const",
		"sac_rand",
		"cover_off",
		"early_off",
		"b2_ack_reduced",
		"b2_ack_plus_morph_off",
	}
}
