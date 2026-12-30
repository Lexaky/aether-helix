//go:build !windows

package main

import (
	"errors"
	"net/netip"
)

type wfpKillSwitch struct{}

func newWFPKillSwitch(_ bool) *wfpKillSwitch { return &wfpKillSwitch{} }
func (k *wfpKillSwitch) Armed() bool         { return false }
func (k *wfpKillSwitch) SetPersistent(_ bool) {}
func (k *wfpKillSwitch) ArmOrUpdate(_ uint64, _ bool, _ []netip.Addr, _ ...netip.Prefix) error {
	return errors.New("WFP kill switch is Windows-only")
}
func (k *wfpKillSwitch) HoldAcrossReconnect(_ []netip.Addr) error { return nil }
func (k *wfpKillSwitch) Disarm() error                            { return nil }

func ClearPersistentWFPKillSwitch() error {
	return errors.New("WFP kill switch recovery is Windows-only")
}
