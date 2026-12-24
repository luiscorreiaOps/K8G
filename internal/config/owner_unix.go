//go:build unix

package config

import (
	"errors"
	"os"
	"syscall"
)

// ownedByUserOrRoot refuses a configuration file another account owns: it
// could change the file's mode or content whatever its mode is now.
func ownedByUserOrRoot(st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("config file: cannot read the owner")
	}
	if uid := int(sys.Uid); uid != os.Getuid() && uid != 0 {
		return errors.New("config file must be owned by the current user or root")
	}
	return nil
}
