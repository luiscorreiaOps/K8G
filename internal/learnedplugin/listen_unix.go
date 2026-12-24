//go:build unix

package learnedplugin

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// lockSocketPath takes an exclusive flock on path + ".lock" without
// waiting. The kernel drops it when the holder exits, however it exits, so
// a held lock always means a live server on path.
func lockSocketPath(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600) // #nosec G304 -- next to the socket, in a directory listenUnix checked
	if err != nil {
		return nil, fmt.Errorf("socket lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor fits in int
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("another process is serving on %s; stop it or pass another --listen", path)
		}
		return nil, fmt.Errorf("socket lock: %w", err)
	}
	return func() { _ = f.Close() }, nil
}

// listenRestricted creates the socket and sets its mode to 0660 before
// returning, without touching the process-wide umask. Between bind and
// chmod the socket has the umask's mode, but it lives in a directory
// listenUnix checked is not writable by group or others and that only the
// user and its group can traverse, so no other account can reach it.
func listenRestricted(path string) (net.Listener, error) {
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// #nosec G302 -- 0660: the scanner connects through the shared group.
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func ownedBySelf(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Getuid()
}
