//go:build windows

package main

import "os"

func notifyReloadSignal() chan os.Signal {
	return make(chan os.Signal, 1)
}
