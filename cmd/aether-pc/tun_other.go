//go:build !windows

package main

import (
	"errors"

	"proto-lab/pkg/aether/core"
)

type tunManager struct{}

func newTunManager(_ *core.ClientEngine) *tunManager {
	return &tunManager{}
}

func (m *tunManager) Active() bool                 { return false }
func (m *tunManager) Warning() string              { return "" }
func (m *tunManager) KillSwitchArmed() bool        { return false }
func (m *tunManager) SetPersistentKillSwitch(bool) {}

func (m *tunManager) CheckPrereqs() error {
	return errors.New("Windows TUN mode is only supported on Windows")
}

func (m *tunManager) Start(_ core.Config) error {
	return errors.New("Windows TUN mode is only supported on Windows")
}

func (m *tunManager) StopForReconnect(_ core.Config) {}
func (m *tunManager) Stop()                          {}
