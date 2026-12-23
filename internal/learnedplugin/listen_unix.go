//go:build unix

package learnedplugin

import (
	"net"
	"os"
	"syscall"
)

// listenRestricted creates the socket with mode 0660 from the start: the
// umask is narrowed around bind, so no other account can connect in
// between.
func listenRestricted(path string) (net.Listener, error) {
	old := syscall.Umask(0o117)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	return ln, err
}

func ownedBySelf(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Getuid()
}
