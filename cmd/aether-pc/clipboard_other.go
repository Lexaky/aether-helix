//go:build !windows

package main

import "errors"

func initWindowsConsole(_ string) {}

func readClipboardText() (string, error) {
	return "", errors.New("буфер обмена поддерживается только в Windows (используйте вставку терминала)")
}

func writeClipboardText(_ string) error {
	return errors.New("буфер обмена поддерживается только в Windows")
}
