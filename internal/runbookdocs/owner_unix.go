//go:build unix

package runbookdocs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// ownedByUserOrRoot refuses a path another account could have written:
// its owner can change its mode and content whatever the mode is now.
func ownedByUserOrRoot(info fs.FileInfo) error {
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("has an owner K8G cannot read")
	}
	if uid := int(sys.Uid); uid != os.Getuid() && uid != 0 {
		return fmt.Errorf("is owned by uid %d, not you (uid %d) or root; copy the runbooks to a directory you own", uid, os.Getuid())
	}
	return nil
}
