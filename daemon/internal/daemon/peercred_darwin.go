//go:build darwin

package daemon

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerCredentials reads the kernel-authenticated identity of the process on
// the other end of a unix socket (LOCAL_PEERCRED).  On Darwin xucred reports
// the effective gid as groups[0]; there is no pid.
func peerCredentials(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var out PeerCred
	var credErr error
	err = raw.Control(func(fd uintptr) {
		xu, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil {
			credErr = e
			return
		}
		out.UID = xu.Uid
		n := int(xu.Ngroups)
		if n > len(xu.Groups) {
			n = len(xu.Groups)
		}
		for i := 0; i < n; i++ {
			out.Groups = append(out.Groups, xu.Groups[i])
		}
		if n > 0 {
			out.GID = xu.Groups[0]
		}
	})
	if err != nil {
		return PeerCred{}, err
	}
	if credErr != nil {
		return PeerCred{}, credErr
	}
	return out, nil
}
