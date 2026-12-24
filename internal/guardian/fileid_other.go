//go:build !unix

package guardian

import "io/fs"

// fileIdentity is not implemented on non-unix platforms; ok is always
// false, so rotation detection falls back to the size check.
func fileIdentity(fs.FileInfo) (dev, ino uint64, ok bool) {
	return 0, 0, false
}

// openNoFollowFlags is empty where O_NOFOLLOW does not exist; the Lstat
// check and SameFile comparison in LoadCheckpoint still apply.
const openNoFollowFlags = 0

// isSymlinkOpenError is always false without O_NOFOLLOW.
func isSymlinkOpenError(error) bool { return false }

// fileOwner is not implemented on non-unix platforms; ok is always false,
// so ownership is not checked there.
func fileOwner(fs.FileInfo) (uid uint32, ok bool) {
	return 0, false
}
