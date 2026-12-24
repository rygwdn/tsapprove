//go:build linux

package daemon

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerCredentials reads SO_PEERCRED.  Linux does not report supplementary
// groups here, so only the primary gid is checked; the socket's 0660 mode is
// the primary gate for group access.
func peerCredentials(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var out PeerCred
	var credErr error
	err = raw.Control(func(fd uintptr) {
		u, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil {
			credErr = e
			return
		}
		out.UID = u.Uid
		out.GID = u.Gid
		out.Groups = []uint32{u.Gid}
		out.PID = u.Pid
	})
	if err != nil {
		return PeerCred{}, err
	}
	if credErr != nil {
		return PeerCred{}, credErr
	}
	return out, nil
}
