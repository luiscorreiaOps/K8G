//go:build unix

package guardian

import (
	"errors"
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

// openNoFollowFlags makes LoadCheckpoint's open fail on a symlink and
// never block on a FIFO planted in place of the checkpoint.
const openNoFollowFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// isSymlinkOpenError reports whether err is what an O_NOFOLLOW open
// returns for a symlink (ELOOP on Linux and macOS, EMLINK on FreeBSD).
func isSymlinkOpenError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}

// fileOwner returns info's owning uid.
func fileOwner(info fs.FileInfo) (uid uint32, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
