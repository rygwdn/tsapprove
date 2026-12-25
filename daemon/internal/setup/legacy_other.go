//go:build !darwin && !linux

package setup

// Unsupported platforms have no real state-directory migration: setup
// refuses system operations there anyway.

func legacyRootOwned(string) ([]string, error) { return nil, nil }
