//go:build !windows

package main

import "fmt"

func SetSystemProxy(enable bool, httpProxyAddr string) error {
	return fmt.Errorf("system proxy auto-config is Windows-only")
}

func SetSystemProxyWithBackup(enable bool, httpProxyAddr, backupPath string) error {
	return fmt.Errorf("system proxy auto-config is Windows-only")
}

func RecoverStaleSystemProxy(backupPath, configuredHTTPAddr string) (bool, string, error) {
	return false, "", nil
}
