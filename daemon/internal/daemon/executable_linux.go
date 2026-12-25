//go:build linux

package daemon

import "syscall"

// mtimeNS is the file's modification time in nanoseconds (TSA-02 identity).
func mtimeNS(st *syscall.Stat_t) int64 {
	return st.Mtim.Sec*1e9 + st.Mtim.Nsec
}
