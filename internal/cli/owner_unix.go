//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
)

// ownedByUserOrRoot refuses a secret file another account owns: that
// account knows the secret, and could change the file's mode or content
// whatever its mode is now. Root-owned files (for example Kubernetes
// Secret volumes) stay accepted.
func ownedByUserOrRoot(st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the file owner")
	}
	if uid := int(sys.Uid); uid != os.Getuid() && uid != 0 {
		return errors.New("must be owned by the current user or root")
	}
	return nil
}
