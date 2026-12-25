//go:build darwin || linux

package daemon

import (
	"os"
	"syscall"
)

// fileOwnerUID reports the owning uid of a file on unix-like systems.
func fileOwnerUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// fileOwnerGID reports the owning gid of a file on unix-like systems.
func fileOwnerGID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Gid, true
}
