//go:build unix

package consolecfg

import (
	"errors"
	"os"
	"syscall"
)

// testOtherOwner makes ownedByUser report another owner, for tests that
// cannot chown.
var testOtherOwner bool

// ownedByUser refuses a file another account owns: that account could
// change its content or mode whatever its mode is now.
func ownedByUser(st os.FileInfo, what string) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New(what + ": cannot read the owner")
	}
	if int(sys.Uid) != os.Getuid() || testOtherOwner {
		return errors.New(what + " is owned by another account; K8G reads only your own")
	}
	return nil
}

// noFollow makes an open fail on a symbolic link at the last path
// element, so a link swapped in after a check is never followed.
const noFollow = syscall.O_NOFOLLOW
