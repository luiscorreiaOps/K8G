//go:build unix

package learnedpack

import (
	"errors"
	"os"
	"syscall"
)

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
