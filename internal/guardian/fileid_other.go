//go:build !unix

package guardian

import "io/fs"

// fileIdentity has no portable, non-unix implementation here (this
// project's own release targets are linux and darwin, both unix); ok is
// always false, so Tick simply falls back to its size-only rotation
// heuristic on any other platform instead of guessing at a syscall shape
// it cannot verify.
func fileIdentity(fs.FileInfo) (dev, ino uint64, ok bool) {
	return 0, 0, false
}
