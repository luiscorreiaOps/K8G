//go:build unix

package guardian

import (
	"io/fs"
	"syscall"
)

// fileIdentity returns the (device, inode) of info, which survives renames
// and differs between files that are both in use. ok is false if Sys() is
// not a *syscall.Stat_t.
func fileIdentity(info fs.FileInfo) (dev, ino uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}
