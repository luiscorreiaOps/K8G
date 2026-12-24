//go:build !linux

package extanalyzer

import (
	"errors"
	"net"
)

// peerCredentials is false: only Linux reports the peer's UID here, so a
// declared UID is checked against the socket file's owner only.
const peerCredentials = false

func peerUID(net.Conn) (uint32, error) {
	return 0, errors.New("peer credentials are read only on Linux")
}
