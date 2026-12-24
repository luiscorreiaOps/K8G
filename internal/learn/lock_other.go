//go:build !unix

package learn

import "os"

// Without flock, writers are not serialized; Commit still never overwrites
// a generation.
func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- path is the pack root's lock file
}

func tryLock(*os.File) (bool, error) { return true, nil }

func unlock(*os.File) {}
