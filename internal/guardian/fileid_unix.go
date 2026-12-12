//go:build unix

package guardian

import (
	"io/fs"
	"syscall"
)

// fileIdentity extracts the (device, inode) pair identifying the actual
// underlying file info refers to -- stable across renames of the path
// that points at it, and guaranteed different for any two files that are
// not the exact same inode (the kernel never reuses an inode on a given
// device while it is still referenced, which is all this needs). ok is
// false only if the platform's os.FileInfo.Sys() does not carry a
// syscall.Stat_t (never the case on the unix build-tag targets this
// covers, but Tick falls back to its size-only heuristic rather than
// assuming so).
func fileIdentity(info fs.FileInfo) (dev, ino uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}
