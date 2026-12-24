//go:build darwin

package cli

import "tsapprove/internal/setup"

// realOps returns the platform's Ops adapter; per-OS files so the other
// adapters stay build-tagged. Tests exercise the Ops interface with fakes.
func realOps() setup.Ops { return setup.DarwinOps{} }
