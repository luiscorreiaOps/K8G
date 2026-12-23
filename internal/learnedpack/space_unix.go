//go:build unix

package learnedpack

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// availableBytes is the space available to unprivileged users in dir's
// file system.
func availableBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil // #nosec G115 -- block size is positive
}

// ownedByUserOrRoot refuses a file another account could have written.
func ownedByUserOrRoot(st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner")
	}
	if uid := int(sys.Uid); uid != os.Getuid() && uid != 0 {
		return errors.New("owned by another user")
	}
	return nil
}
