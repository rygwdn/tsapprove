//go:build darwin || linux

package launch

import "os"

// The live accessors live in a build-tagged file so the pure predicate and
// its table test compile on every platform (including the unsupported ones,
// where Verify must still fail closed).

func envGetenv(k string) string { return os.Getenv(k) }

func ppidOfSelf() int { return os.Getppid() }
