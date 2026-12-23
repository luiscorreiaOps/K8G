//go:build unix

package local

import (
	"errors"
	"os"
	"syscall"
)

// openAuditFile opens path for appending, creating it 0600, and refuses a
// symlink in the final component (O_NOFOLLOW) instead of checking it
// first, so there is no window to swap the path.
func openAuditFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, syscall.ELOOP) {
		return nil, errors.New("egress audit file must be a regular file, not a symlink")
	}
	return f, err
}

// checkAuditOwner requires the file to belong to the current user.
func checkAuditOwner(st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != os.Getuid() {
		return errors.New("egress audit file must be owned by the current user")
	}
	return nil
}
