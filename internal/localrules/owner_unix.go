//go:build unix

package localrules

import (
	"errors"
	"os"
	"syscall"
)

// ownedByUserOrRoot refuses a file another account could have written:
// its owner can change its mode and content whatever the mode is now.
func ownedByUserOrRoot(st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("local rules file: cannot read the owner")
	}
	if uid := int(sys.Uid); uid != os.Getuid() && uid != 0 {
		return errors.New("local rules file must be owned by the current user or root")
	}
	return nil
}
