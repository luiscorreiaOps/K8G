package remediation

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// readPrivateFile reads a credential or policy file under one rule set,
// shared by ReadPrivate and the executor/verifier kubeconfigs.
//
// The file is opened inside its own directory (os.OpenRoot), so a symlink
// may resolve within that directory, as in a mounted Kubernetes Secret
// (policy.json -> ..data/policy.json), but never leave it, and the checks
// run on the opened file, not on the path. It must be a regular file that
// neither its group nor others may write or execute, and others may not
// read. It must be owned by the current user or by root; group read is
// accepted only for a root-owned file whose group is this process's own
// group, which is what the kubelet writes for a Secret volume under the
// Pod's fsGroup. A file on a workstation stays 0600 or 0400.
func readPrivateFile(path string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("trusted input must be a private regular file")
	}
	if err := privateOwnerAndMode(st); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("trusted input exceeds its size limit")
	}
	return raw, nil
}
