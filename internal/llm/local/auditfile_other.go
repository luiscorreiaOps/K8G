//go:build !unix

package local

import (
	"errors"
	"os"
)

// openAuditFile opens path for appending, creating it 0600. Without
// O_NOFOLLOW it refuses a symlink by Lstat and then requires the opened
// file to be the one it checked.
func openAuditFile(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err == nil && before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("egress audit file must be a regular file, not a symlink")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if before != nil {
		if opened, serr := f.Stat(); serr != nil || !os.SameFile(before, opened) {
			_ = f.Close()
			return nil, errors.New("egress audit file changed while it was being opened")
		}
	}
	return f, nil
}

// checkAuditOwner has no portable owner check on this platform; the mode
// check still applies.
func checkAuditOwner(os.FileInfo) error { return nil }
