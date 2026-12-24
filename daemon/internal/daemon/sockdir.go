package daemon

import (
	"fmt"
	"os"
)

// checkSocketDir refuses a control-socket directory that another user could
// write to or replace.  The socket's peer credentials are the daemon's only
// kernel-backed authentication of a client, so the directory holding the
// socket must be private to the daemon's effective user: a real directory (not
// a symlink), owned by that uid, with no other permission bits and no group
// write. Group read/execute (0750) is allowed so members of the socket's group
// (e.g. the unprivileged UI account) can traverse to the 0660 socket, while
// still being unable to unlink or create anything in the directory.
//
// This is defence in depth for the 0660 root:tsapprove socket: even a group
// member who may connect must not be able to unlink and re-create the socket
// under a different owner.
func checkSocketDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket directory %s is a symlink; refusing to use it", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("socket directory %s is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o007 != 0 || perm&0o020 != 0 {
		return fmt.Errorf("socket directory %s is writable by group or accessible by other (%04o); want 0750 (root:group, no group write) or 0700", dir, perm)
	}
	euid := uint32(os.Geteuid())
	if uid, ok := fileOwnerUID(fi); ok && uid != euid {
		return fmt.Errorf("socket directory %s is owned by uid %d, not the daemon's uid %d", dir, uid, euid)
	}
	return nil
}
