//go:build linux

package cli

import "tsapprove/internal/setup"

func realOps() setup.Ops { return setup.LinuxOps{} }
