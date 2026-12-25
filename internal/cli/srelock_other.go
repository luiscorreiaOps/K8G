//go:build !unix

package cli

import "os"

// Without flock, SRE edits are not serialized; an edit still refuses a
// file that changed after it was read.
func openSRELock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the sre-audit.log next to --sre-file
}

func trySRELock(*os.File) (bool, error) { return true, nil }

func sreUnlock(*os.File) {}
