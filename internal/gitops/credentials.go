// Package gitops drafts a Git branch, commit and pull request for a
// GitOps-managed target, which actionplan and remediation deny. Nothing
// here writes to the cluster: the change lands only when a human merges the
// pull request and the owning GitOps controller reconciles it.
package gitops

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// maxCredentialBytes bounds how much of a credentials file is read.
const maxCredentialBytes = 1 << 16

// Credentials is a Git host write credential: a personal access token over
// HTTPS, which GitHub, GitLab and Gitea all accept. Operators should scope
// it to the single target repository; this package cannot enforce that,
// and never logs or persists the token.
type Credentials struct {
	Username string `json:"username"`
	Token    string `json:"token"`
}

// LoadCredentials reads a private (0600 or stricter) JSON credentials file:
// regular file only, bounded size, no unknown fields or trailing data, and
// the opened file must be the one that was stat'ed.
func LoadCredentials(path string) (Credentials, error) {
	var c Credentials
	st, err := os.Lstat(path)
	if err != nil {
		return c, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return c, errors.New("gitops credentials must be a private regular file (mode 0600 or stricter)")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return c, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return c, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return c, errors.New("gitops credentials changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCredentialBytes+1))
	if err != nil {
		return c, err
	}
	if len(raw) > maxCredentialBytes {
		return c, errors.New("gitops credentials exceed 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return c, errors.New("trailing data in gitops credentials")
	}
	if c.Username == "" || c.Token == "" {
		return c, errors.New("gitops credentials require both username and token")
	}
	return c, nil
}
