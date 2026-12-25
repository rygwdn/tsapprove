package daemon

import (
	"fmt"
	"os"
)

// Trusted-path helpers (TSA-13).  The daemon runs as root and opens these
// paths on behalf of nobody; a symlink, a directory owned by another user,
// or a group/other-writable pre-existing directory would let that other
// user redirect or read root-owned state.  Every open goes through
// openTrustedFile (openat + O_NOFOLLOW where the platform supports it) and
// every parent directory through ensurePrivateDir, which refuses rather
// than silently repairing a directory it does not own.  Only the immediate
// parent is verified as a trusted root-owned parent: ancestors such as
// /var/run -> /run and /etc -> private/etc are legitimate system symlinks
// and are root-owned by construction on a real install, and a verified
// parent that is not group/world-writable cannot have its contents swapped
// through them.

// ensurePrivateDir creates dir (0700) if missing and verifies an existing
// one: a real directory (not a symlink), owned by the daemon's euid, and
// not writable by group or other.  SPEC.md §8 state dirs are 0700; a
// root-owned read-only-to-others ancestor (0755) is also trusted.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing directory %s: it is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("refusing directory %s: not a directory", dir)
	}
	euid := uint32(os.Geteuid())
	if uid, ok := fileOwnerUID(fi); ok && uid != euid {
		return fmt.Errorf("refusing directory %s: owned by uid %d, not the daemon's uid %d", dir, uid, euid)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("refusing directory %s: writable by group or other (%04o); want 0700", dir, perm)
	}
	return nil
}

// checkTrustedDirHandle verifies an opened parent-directory handle: the
// directory we are about to open a file through must be a real directory,
// owned by the daemon's euid or by root (a root-owned system directory such
// as /etc or / is a trusted parent for a non-root reader; a directory
// owned by any other user is controlled by that user and is refused), and
// not group/world-writable.  For a root daemon euid==0, so the parent must
// be root-owned.  Checking the handle (fstat) rather than the path closes
// the rename-between-check-and-use race: whatever the path resolves to
// now, the fd still points at the directory we verified.
func checkTrustedDirHandle(name string, p *os.File) error {
	fi, err := p.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("refusing %s: trusted parent is not a directory (%s)", name, fi.Mode().Type())
	}
	euid := uint32(os.Geteuid())
	if uid, ok := fileOwnerUID(fi); ok && uid != euid && uid != 0 {
		return fmt.Errorf("refusing %s: trusted parent owned by uid %d, not the daemon's uid %d or root", name, uid, euid)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("refusing %s: trusted parent writable by group or other (%04o)", name, perm)
	}
	return nil
}

// checkOpenedPrivateFile applies checkPrivateFile to an open handle.
func checkOpenedPrivateFile(path string, f *os.File, euid int) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	return checkPrivateFile(path, fi, euid)
}
