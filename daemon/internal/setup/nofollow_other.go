//go:build !darwin && !linux

package setup

// flagNoFollow is unavailable on this platform; the Lstat-based checks in
// defs.go/setup.go still refuse a symlinked final component before writing.
const flagNoFollow = 0
