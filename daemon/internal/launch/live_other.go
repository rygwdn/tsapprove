//go:build !darwin && !linux

package launch

// No live accessors on unsupported platforms: VerifySelf can still be called
// but Verify rejects the platform first, so these stubs are never reached in
// practice.

func envGetenv(string) string { return "" }

func ppidOfSelf() int { return -1 }
