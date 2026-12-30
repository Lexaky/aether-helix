//go:build !windows

package main

func sealSecretAtRest(plain string) (string, error) {
	return plain, nil
}

func unsealSecretAtRest(stored string) (string, bool, error) {
	return stored, false, nil
}
