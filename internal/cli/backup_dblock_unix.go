//go:build unix

package cli

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// sqliteInUse reports whether another process has the SQLite database at
// path open. Every connection in WAL mode holds a shared lock on the
// "dead man switch" byte (offset 128) of <path>-shm, and a connection in
// any mode holds the database file's lock bytes while it reads or
// writes; a lock another process holds on either means it is in use.
// A lock this process holds is not seen (POSIX locks are per process).
func sqliteInUse(path string) (bool, error) {
	probe := func(file string, start, length int64) (bool, error) {
		f, err := os.Open(file)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		defer f.Close()
		lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: start, Len: length}
		if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk); err != nil {
			return false, err
		}
		return lk.Type != syscall.F_UNLCK, nil
	}
	if used, err := probe(path+"-shm", 120, 9); used || err != nil {
		return used, err
	}
	// PENDING_BYTE (0x40000000), RESERVED and the 510 SHARED bytes.
	return probe(path, 0x40000000, 512)
}
