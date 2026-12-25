//go:build !darwin && !linux

package daemon

import (
	"os"
	"path/filepath"
)

// openTrustedFile has no openat on this platform; it verifies the parent
// directory from a handle and then opens the final component by path (the
// O_NOFOLLOW refusal and the handle-based regular-file/owner checks in the
// callers still apply).
func openTrustedFile(path string, flags int) (*os.File, error) {
	dir := filepath.Dir(path)
	p, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	if err := checkTrustedDirHandle(path, p); err != nil {
		return nil, err
	}
	return os.OpenFile(path, flags, 0o600)
}
