//go:build !windows

package main

import (
	"os"
)

func setOwnerOnlyACL(path string) error {
	if path == "" {
		return nil
	}
	return os.Chmod(path, 0600)
}

func createPrivateTempFile(dir, prefix string) (*os.File, error) {
	f, err := os.CreateTemp(dir, prefix+"*")
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0600)
	return f, nil
}

func ensurePrivateDir(dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0700)
}
