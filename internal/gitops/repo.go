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
)

// CommitAuthor identifies who authored the drafted commit -- always
// attributed to the operator whose credentials are used, never to any
// fixed "k8g" identity, since this project never attributes its own
// authorship to generated commits (see project convention: no AI/tool
// attribution in any commit this project creates). The caller supplies
// name/email explicitly; this package never invents one.
type CommitAuthor struct {
	Name  string
	Email string
}

// Repo is one cloned working copy, scoped to a single temporary
// directory this package owns -- never an existing path the caller might
// care about, so Close can always safely remove it.
type Repo struct {
	dir  string
	repo *git.Repository
	auth *githttp.BasicAuth
}

// Clone performs a shallow (depth 1), single-branch clone of repoURL at
// baseBranch into a fresh temporary directory. creds authenticates both
// this clone and any later Push via the same HTTP Basic Auth scheme
// GitHub/GitLab/Gitea all accept for a Personal Access Token.
func Clone(repoURL, baseBranch string, creds Credentials) (*Repo, error) {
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
		os.RemoveAll(dir)
		return nil, fmt.Errorf("clone %s: %w", repoURL, err)
	}
	return &Repo{dir: dir, repo: repo, auth: auth}, nil
}

// Dir is the real on-disk working copy path -- PatchReplicas (or any
// other file edit) operates directly on files under here.
func (r *Repo) Dir() string { return r.dir }

// Close removes the temporary working copy. The caller is responsible
// for calling this exactly once after it no longer needs Dir().
func (r *Repo) Close() error {
	if r.dir == "" {
		return nil
	}
	return os.RemoveAll(r.dir)
}

// CreateBranch creates and checks out a new local branch from the
// currently checked-out commit (the tip of baseBranch, from Clone). Call
// this BEFORE editing any file in Dir(): go-git's own Checkout correctly
// refuses to switch branches once the worktree has unstaged changes, the
// same way plain `git checkout -b` would.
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

// CommitAll stages every modified/deleted tracked file (new, untracked
// files are deliberately NOT staged -- this package only ever edits an
// existing manifest file in place, never creates new ones, so an
// untracked file appearing would itself be a sign something unexpected
// happened) and commits them.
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
