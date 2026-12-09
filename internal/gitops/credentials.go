// Package gitops drafts a reviewable Git branch/commit/pull request for a
// GitOps-managed target instead of a denied direct imperative cluster
// patch -- a genuinely separate path from internal/actionplan/internal/
// remediation (which remain completely unchanged: a GitOps-managed target
// is still, and will always be, denied there). Nothing here ever writes
// to the live cluster; it only writes to a Git working copy and, if a
// pull-request API is configured, opens a PR through it. The actual
// cluster change only ever happens if and when a human merges that PR and
// the owning GitOps controller (Argo CD, Flux, ...) reconciles it --
// never something this project triggers itself.
package gitops

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// maxCredentialBytes bounds how much of a credentials file this package
// will ever read, independent of what the file claims to contain --
// matches the same defense-in-depth bound used for every other trusted
// input file in this project (e.g. internal/remediation.ReadPrivate).
const maxCredentialBytes = 1 << 16

// Credentials is a Git host's write credential -- a Personal Access
// Token (or equivalent), the simplest mechanism common to GitHub, GitLab
// and Gitea alike, consistent with this project's own existing
// all-HTTPS, no-SSH-anywhere posture (every other external backend this
// project talks to -- Prometheus, Loki, Grafana, Tempo, Alertmanager --
// is HTTPS too). Deliberately NOT a GitHub App / OIDC-based short-lived
// token: that would need a registered App/OIDC provider per Git host,
// out of scope for a tool meant to work generically against whichever
// host an operator's Argo CD Application already points at. An operator
// mints this token out of band (their Git host's own UI/API), scoped to
// write access on exactly the one repository this is used against --
// this package has no way to enforce that scoping itself, only to never
// widen it (the token is never logged, echoed, or persisted anywhere
// beyond this one file).
type Credentials struct {
	Username string `json:"username"`
	Token    string `json:"token"`
}

// LoadCredentials reads a strict, private (0600 or stricter) JSON
// credentials file -- the same "trusted input file" discipline already
// used for this project's lab remediation policy/approval files
// (internal/remediation.ReadPrivate): regular file only, bounded size,
// no unknown fields, no trailing data, no TOCTOU between stat and open.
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
