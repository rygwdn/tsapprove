//go:build !darwin && !linux

package daemon

import "os"

// fileOwnerUID is unavailable on this platform; callers skip the ownership
// check rather than guessing.
func fileOwnerUID(os.FileInfo) (uint32, bool) { return 0, false }

// fileOwnerGID is unavailable on this platform; callers skip the ownership
// check rather than guessing.
func fileOwnerGID(os.FileInfo) (uint32, bool) { return 0, false }
