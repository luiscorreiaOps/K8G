//go:build unix

package learnedplugin

import (
	"net"
	"os"
	"syscall"
)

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
