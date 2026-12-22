//go:build !unix

package guardian

import "io/fs"

// fileIdentity is not implemented on non-unix platforms; ok is always
// false, so rotation detection falls back to the size check.
func fileIdentity(fs.FileInfo) (dev, ino uint64, ok bool) {
	return 0, 0, false
}
