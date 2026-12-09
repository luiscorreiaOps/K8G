package gitops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// seedBareRepo creates a real bare git repository (acting as "origin",
// the same role a real GitHub/GitLab/Gitea-hosted repo plays) with one
// commit containing a Deployment manifest, using go-git directly (not
// this package's own Clone/CommitAll/Push, so these tests exercise those
// functions against a genuinely independent git implementation path, not
// a tautology). Returns the bare repo's own filesystem path (usable
// directly as a git remote URL) and the real name of its default branch
// (go-git's own default, deliberately not assumed/hardcoded here).
func seedBareRepo(t *testing.T) (bareDir, branch string) {
	t.Helper()
	bareDir = t.TempDir()
	if _, err := git.PlainInit(bareDir, true); err != nil {
		t.Fatal(err)
	}
	seedDir := t.TempDir()
	seedRepo, err := git.PlainInit(seedDir, false)
	if err != nil {
		t.Fatal(err)
	}
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout
  namespace: demo
spec:
  replicas: 1
`
	if err := os.WriteFile(filepath.Join(seedDir, "checkout.yaml"), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}
	wt, err := seedRepo.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Add("checkout.yaml"); err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Commit("seed", &git.CommitOptions{Author: &object.Signature{Name: "seed", Email: "seed@example.com", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := seedRepo.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{bareDir}}); err != nil {
		t.Fatal(err)
	}
	if err := seedRepo.Push(&git.PushOptions{RemoteName: "origin"}); err != nil {
		t.Fatal(err)
	}
	head, err := seedRepo.Head()
	if err != nil {
		t.Fatal(err)
	}
	return bareDir, strings.TrimPrefix(head.Name().String(), "refs/heads/")
}

func testCredentials() Credentials { return Credentials{Username: "test", Token: "test"} }

func TestCloneCreateBranchCommitAndPushRoundTrip(t *testing.T) {
	bareDir, branch := seedBareRepo(t)

	repo, err := Clone(bareDir, branch, testCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	// CreateBranch must happen on a clean worktree -- before editing any
	// file, not after (go-git's own Checkout correctly refuses to switch
	// branches with unstaged changes present, confirmed by this test
	// initially failing when these two steps were in the other order).
	if err := repo.CreateBranch("k8g/scale-checkout"); err != nil {
		t.Fatal(err)
	}

	patch, err := PatchReplicas(repo.Dir(), "Deployment", "demo", "checkout", 2)
	if err != nil {
		t.Fatal(err)
	}
	if patch.BeforeValue != 1 || patch.AfterValue != 2 {
		t.Fatalf("unexpected patch: %+v", patch)
	}

	if err := repo.CommitAll("Scale checkout to 2 replicas", CommitAuthor{Name: "operator", Email: "operator@example.com"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.Push("k8g/scale-checkout"); err != nil {
		t.Fatal(err)
	}

	// Verify independently: clone the bare repo fresh at the pushed
	// branch and confirm the real content landed, not just that no error
	// was returned.
	verifyDir := t.TempDir()
	verifyRepo, err := git.PlainClone(verifyDir, false, &git.CloneOptions{URL: bareDir, ReferenceName: "refs/heads/k8g/scale-checkout", SingleBranch: true})
	if err != nil {
		t.Fatal(err)
	}
	head, err := verifyRepo.Head()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := verifyRepo.CommitObject(head.Hash())
	if err != nil {
		t.Fatal(err)
	}
	if commit.Message != "Scale checkout to 2 replicas" {
		t.Fatalf("unexpected commit message: %q", commit.Message)
	}
	if commit.Author.Name != "operator" || commit.Author.Email != "operator@example.com" {
		t.Fatalf("unexpected commit author: %+v", commit.Author)
	}
	raw, err := os.ReadFile(filepath.Join(verifyDir, "checkout.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout\n  namespace: demo\nspec:\n  replicas: 2\n" {
		t.Fatalf("unexpected pushed manifest content:\n%s", raw)
	}
}

func TestCommitAllRefusesUntrackedFiles(t *testing.T) {
	bareDir, branch := seedBareRepo(t)
	repo, err := Clone(bareDir, branch, testCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	if err := repo.CreateBranch("k8g/scale-checkout"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo.Dir(), "new-file.yaml"), []byte("kind: Secret\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := repo.CommitAll("should fail", CommitAuthor{Name: "a", Email: "a@example.com"}, time.Now()); err == nil {
		t.Fatal("expected an unexpected untracked file to be refused, never silently committed")
	}
}

func TestCommitAllRefusesWhenNothingChanged(t *testing.T) {
	bareDir, branch := seedBareRepo(t)
	repo, err := Clone(bareDir, branch, testCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	if err := repo.CreateBranch("k8g/noop"); err != nil {
		t.Fatal(err)
	}
	if err := repo.CommitAll("should fail", CommitAuthor{Name: "a", Email: "a@example.com"}, time.Now()); err == nil {
		t.Fatal("expected a no-op commit (nothing modified) to be refused")
	}
}
