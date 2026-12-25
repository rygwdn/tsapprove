//go:build !darwin && !linux

package daemon

import "syscall"

// mtimeNS has no portable Stat_t field on this platform; the identity falls
// back to device, inode, size and mode.
func mtimeNS(st *syscall.Stat_t) int64 { return 0 }
