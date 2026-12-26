//go:build linux || darwin || freebsd

package learnedpack

import "golang.org/x/sys/unix"

// availableBytes is the space available to unprivileged users in dir's
// file system.
func availableBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return nonNegative(st.Bavail) * nonNegative(st.Bsize), nil
}

// nonNegative converts a statfs field to uint64; its type differs by
// system (uint64 on Linux, int64 on FreeBSD, uint32 on macOS), and a
// negative count means none.
func nonNegative[T ~int32 | ~int64 | ~uint32 | ~uint64](v T) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v) // #nosec G115 -- checked not negative
}
