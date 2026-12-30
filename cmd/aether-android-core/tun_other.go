//go:build !linux

package main

import "proto-lab/pkg/aether/core"

type tunManager struct{}

func newTunManager(_ *core.ClientEngine) *tunManager { return &tunManager{} }
func (m *tunManager) Active() bool                   { return false }
func (m *tunManager) StartListener(_ string) error   { return nil }
func (m *tunManager) ResetDNSConn()                {}
func (m *tunManager) SetAPIToken(_ string)         {}
func (m *tunManager) SetMailMode(_ bool)           {}
func (m *tunManager) SetIPv6Disabled(_ bool)       {}
func (m *tunManager) ResetNetwork()                {}
func (m *tunManager) StopTun()                       {}
func (m *tunManager) Close()                         {}
