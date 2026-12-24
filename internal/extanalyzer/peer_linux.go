//go:build linux

package extanalyzer

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// peerCredentials reports whether peerUID works on this platform.
const peerCredentials = true

// peerUID returns the UID of the process at the other end of a Unix
// socket connection (SO_PEERCRED), recorded by the kernel when the server
// called listen.
func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a Unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}
