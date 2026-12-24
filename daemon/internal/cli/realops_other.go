//go:build !darwin && !linux

package cli

import "tsapprove/internal/setup"

func realOps() setup.Ops { return setup.UnsupportedOps{} }
