//go:build darwin || linux

package daemon

import (
	"net"
	"syscall"
)

// listenUnix binds the control socket with its final mode (0660) from the
// first instant: a unix socket created under a permissive umask would be
// connectable by group/other in the window before the post-listen chmod.
// The umask is process-wide, so callers must bind during startup, before
// serving begins (Listen is exactly that phase).
func listenUnix(path string) (net.Listener, error) {
	old := syscall.Umask(0o117)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}
