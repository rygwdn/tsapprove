//go:build !darwin && !linux

package daemon

import (
	"errors"
	"net"
)

func peerCredentials(*net.UnixConn) (PeerCred, error) {
	return PeerCred{}, errors.New("peer credentials are not implemented on this platform")
}
