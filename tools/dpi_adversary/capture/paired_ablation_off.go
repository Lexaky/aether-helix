//go:build !ablation

package main

func applyAblationArm(arm string) bool {
	return arm == "balanced"
}

func pairedAblationArms() []string {
	return []string{"balanced"}
}
