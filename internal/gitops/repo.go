package gitops

import (
	"errors"
	"fmt"
	"os"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"

	"github.com/luiscorreiaOps/K8G/internal/gitops/transport"
)

// CommitAuthor is the commit author, supplied by the caller (normally the
// operator whose credentials are used). The package never invents one.
type CommitAuthor struct {
	Name  string
	Email string
}

// Repo is a cloned working copy in a temporary directory owned by this
// package, so Close can always remove it.
type Repo struct {
	dir  string
	repo *git.Repository
	auth *githttp.BasicAuth
}

// Clone makes a shallow (depth 1), single-branch clone of repoURL at
// baseBranch into a new temporary directory. creds authenticates the clone
// and later pushes via HTTP Basic Auth.
func Clone(repoURL, baseBranch string, creds Credentials) (*Repo, error) {
	// The token travels with the clone and every push: the URL is checked
	// here, where it leaves, not only by a caller that might forget.
	if err := transport.CheckClone(repoURL); err != nil {
		return nil, fmt.Errorf("gitops: %w", err)
	}
	dir, err := os.MkdirTemp("", "k8g-gitops-*")
	if err != nil {
		return nil, err
	}
	auth := &githttp.BasicAuth{Username: creds.Username, Password: creds.Token}
	opts := &git.CloneOptions{URL: repoURL, Auth: auth, SingleBranch: true, Depth: 1}
	if baseBranch != "" {
		opts.ReferenceName = plumbing.NewBranchReferenceName(baseBranch)
	}
	repo, err := git.PlainClone(dir, false, opts)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("clone %s: %w", repoURL, err)
	}
	return &Repo{dir: dir, repo: repo, auth: auth}, nil
}

// Dir returns the working copy path.
func (r *Repo) Dir() string { return r.dir }

// Close removes the temporary working copy.
func (r *Repo) Close() error {
	if r.dir == "" {
		return nil
	}
	return os.RemoveAll(r.dir)
}

// CreateBranch creates and checks out a new branch from the current commit.
// Call it before editing files: go-git refuses to switch branches with
// unstaged changes.
func (r *Repo) CreateBranch(name string) error {
	if name == "" {
		return errors.New("gitops: branch name must not be empty")
	}
	wt, err := r.repo.Worktree()
	if err != nil {
		return err
	}
	return wt.Checkout(&git.CheckoutOptions{Branch: plumbing.NewBranchReferenceName(name), Create: true})
}

// CommitAll commits every modified or deleted tracked file. An untracked
// file is an error: this package only edits existing manifests, so one
// appearing means something unexpected happened.
func (r *Repo) CommitAll(message string, author CommitAuthor, now time.Time) error {
	if author.Name == "" || author.Email == "" {
		return errors.New("gitops: commit author name and email are required")
	}
	wt, err := r.repo.Worktree()
	if err != nil {
		return err
	}
	status, err := wt.Status()
	if err != nil {
		return err
	}
	changed := false
	for path, s := range status {
		if s.Worktree == git.Untracked {
			return fmt.Errorf("gitops: refusing to commit unexpected untracked file %q", path)
		}
		if s.Worktree != git.Unmodified {
			changed = true
		}
	}
	if !changed {
		return errors.New("gitops: no tracked file was actually modified")
	}
	_, err = wt.Commit(message, &git.CommitOptions{
		All:    true,
		Author: &object.Signature{Name: author.Name, Email: author.Email, When: now},
	})
	return err
}

// Push pushes the currently checked-out branch to origin under the same
// name, creating it on the remote.
func (r *Repo) Push(branch string) error {
	ref := plumbing.NewBranchReferenceName(branch)
	return r.repo.Push(&git.PushOptions{
		RemoteName: "origin",
		RefSpecs:   []config.RefSpec{config.RefSpec(fmt.Sprintf("%s:%s", ref, ref))},
		Auth:       r.auth,
	})
}
