//go:build !unix

package cli

import (
	"errors"
	"io/fs"
	"os"
)

// sqliteInUse cannot see another process's locks here: a database with
// a -wal or -shm file beside it counts as in use.
func sqliteInUse(path string) (bool, error) {
	for _, side := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + side); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}
