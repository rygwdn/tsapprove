//go:build darwin || linux

package daemon

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// openTrustedFile opens the final component of path fd-relative (openat)
// from its already-opened parent-directory handle, with O_NOFOLLOW.  The
// parent is verified from the handle we actually open through (see
// checkTrustedDirHandle): a real directory, owned by the daemon's euid, not
// group/world-writable.  A hostile swap of the parent or the final
// component therefore cannot redirect the open — the fd still refers to the
// verified directory inode, and O_NOFOLLOW makes a symlinked final
// component fail with ELOOP instead of being followed to a target the root
// daemon would then write.
func openTrustedFile(path string, flags int) (*os.File, error) {
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return nil, fmt.Errorf("refusing %s: not a plain file name", path)
	}
	p, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer p.Close()
	if err := checkTrustedDirHandle(path, p); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(p.Fd()), base, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
