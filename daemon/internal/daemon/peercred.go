package daemon

// PeerCred is the kernel-authenticated identity of a unix-socket client.
type PeerCred struct {
	UID    uint32
	GID    uint32
	Groups []uint32
	PID    int32
}

// InGroup reports whether the peer's effective gid or any supplementary group
// equals gid.
func (p PeerCred) InGroup(gid uint32) bool {
	for _, g := range p.Groups {
		if g == gid {
			return true
		}
	}
	return p.GID == gid
}
