//go:build !darwin && !linux

package setup

import "fmt"

// Unsupported platforms have no real adapter: setup refuses system
// operations there rather than guessing. Staging into a -prefix still works
// through NoopOps.

type UnsupportedOps struct{}

func (UnsupportedOps) GOOS() string { return "unsupported" }

func (UnsupportedOps) LookupGroup(string) (uint32, bool, error) { return 0, false, nil }
func (UnsupportedOps) LookupUser(string) (uint32, uint32, bool, error) {
	return 0, 0, false, nil
}
func (UnsupportedOps) CreateGroup(string, uint32) (uint32, error) {
	return 0, fmt.Errorf("setup: no system operations on this platform")
}
func (UnsupportedOps) CreateUser(string, string) (uint32, uint32, error) {
	return 0, 0, fmt.Errorf("setup: no system operations on this platform")
}
func (UnsupportedOps) AddUserToGroup(string, string) error {
	return fmt.Errorf("setup: no system operations on this platform")
}
func (UnsupportedOps) OwnPath(string, uint32, uint32) error     { return nil }
func (UnsupportedOps) LegacyRootOwned(string) ([]string, error) { return nil, nil }
func (UnsupportedOps) RestartService(string, string, string) error {
	return errors.New("setup: no service manager on this platform")
}
func (UnsupportedOps) ServiceRunning(string, string) (bool, error)             { return false, nil }
func (UnsupportedOps) RunningBinaryStale(string, string, string) (bool, error) { return false, nil }
func (UnsupportedOps) RegisterService(string, string, string) error {
	return fmt.Errorf("setup: no system operations on this platform")
}
