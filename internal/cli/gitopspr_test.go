package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// seedGitOpsPRBareRepo creates a real bare git repository (acting as a
// GitOps controller's own remote) seeded with one Deployment manifest
// that has a liveness probe, a memory limit and a CPU request already
// configured -- enough to exercise every gitops-pr operation beyond
// scale, not just replicas.
func seedGitOpsPRBareRepo(t *testing.T) (bareDir, branch string) {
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
  template:
    spec:
      containers:
        - name: web
          image: busybox
          livenessProbe:
            failureThreshold: 3
          resources:
            limits:
              memory: 256Mi
            requests:
              cpu: 1000m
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
	return bareDir, head.Name().Short()
}

// gitOpsManagedBundle loads the project's own shared fixture bundle (the
// same one incidentstore_test.go and others use) and marks its "checkout"
// Deployment as GitOps-managed, recomputing that one Evidence's own
// hash-based ID so the mutated bundle still passes evidence.Validate.
func gitOpsManagedBundle(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range b.Evidence {
		if b.Evidence[i].Observation.Ref.Kind == "Deployment" {
			b.Evidence[i].Observation.Labels = map[string]string{domain.Hash("app.kubernetes.io/managed-by"): domain.Hash("Helm")}
			b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
		}
	}
	return b
}

func noopCollect(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil }

func runGitOpsPR(t *testing.T, bareDir, branchArg, creds string, extraArgs ...string) (bytes.Buffer, error) {
	t.Helper()
	var out bytes.Buffer
	output := "json"
	cmd := gitopsPRCommand(&out, &output, noopCollect)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	if err := evidence.Save(bundlePath, gitOpsManagedBundle(t)); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"deployment/checkout",
		"--file", bundlePath,
		"--repo-url", bareDir,
		"--base-branch", branchArg,
		"--credentials-file", creds,
		"--author-name", "operator", "--author-email", "operator@example.com",
		"--dry-run",
	}
	args = append(args, extraArgs...)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out, err
}

// runGitOpsPRPush is runGitOpsPR without --dry-run: it really pushes the
// drafted branch to bareDir (a real local bare repo, exercised the same
// way internal/gitops/repo_test.go's own push round trip is) and, when
// extraArgs set --pr-owner, really calls into a real prprovider.Provider
// against whatever host extraArgs points --pr-host-url at.
func runGitOpsPRPush(t *testing.T, bareDir, branchArg, creds string, extraArgs ...string) (bytes.Buffer, error) {
	t.Helper()
	var out bytes.Buffer
	output := "json"
	cmd := gitopsPRCommand(&out, &output, noopCollect)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	if err := evidence.Save(bundlePath, gitOpsManagedBundle(t)); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"deployment/checkout",
		"--file", bundlePath,
		"--repo-url", bareDir,
		"--base-branch", branchArg,
		"--branch", fmt.Sprintf("k8g/test-push-%d", time.Now().UnixNano()),
		"--credentials-file", creds,
		"--author-name", "operator", "--author-email", "operator@example.com",
		"--replicas", "2",
	}
	args = append(args, extraArgs...)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out, err
}

func writeTestCredentials(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "creds.json")
	if err := os.WriteFile(path, []byte(`{"username":"test","token":"test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGitOpsPRRestartOperation(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)
	out, err := runGitOpsPR(t, bareDir, branch, creds, "--operation", "restart")
	if err != nil {
		t.Fatalf("gitops-pr restart failed: %v\n%s", err, out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte(`"operation": "restart"`)) {
		t.Fatalf("expected operation restart in output, got:\n%s", out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte(`"restartedAt"`)) {
		t.Fatalf("expected restartedAt in output, got:\n%s", out.String())
	}
}

func TestGitOpsPRFixProbeOperation(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)
	out, err := runGitOpsPR(t, bareDir, branch, creds, "--operation", "fix-probe", "--container", "web")
	if err != nil {
		t.Fatalf("gitops-pr fix-probe failed: %v\n%s", err, out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte(`"beforeFailureThreshold": 3`)) || !bytes.Contains(out.Bytes(), []byte(`"afterFailureThreshold": 5`)) {
		t.Fatalf("expected failureThreshold 3 -> 5 in output, got:\n%s", out.String())
	}
}

func TestGitOpsPRBumpMemoryLimitOperation(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)
	out, err := runGitOpsPR(t, bareDir, branch, creds, "--operation", "bump-memory-limit", "--container", "web")
	if err != nil {
		t.Fatalf("gitops-pr bump-memory-limit failed: %v\n%s", err, out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte(`"beforeMemoryLimit": "256Mi"`)) || !bytes.Contains(out.Bytes(), []byte(`"afterMemoryLimit": "384Mi"`)) {
		t.Fatalf("expected memory limit 256Mi -> 384Mi in output, got:\n%s", out.String())
	}
}

func TestGitOpsPRBumpCPURequestOperation(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)
	out, err := runGitOpsPR(t, bareDir, branch, creds, "--operation", "bump-cpu-request", "--container", "web")
	if err != nil {
		t.Fatalf("gitops-pr bump-cpu-request failed: %v\n%s", err, out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte(`"beforeCpuRequest": "1"`)) || !bytes.Contains(out.Bytes(), []byte(`"afterCpuRequest": "1500m"`)) {
		t.Fatalf("expected CPU request 1 -> 1500m in output, got:\n%s", out.String())
	}
}

func TestGitOpsPRRejectsUnknownOperation(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)
	if _, err := runGitOpsPR(t, bareDir, branch, creds, "--operation", "delete-everything"); err == nil {
		t.Fatal("expected an unknown --operation value to be rejected")
	}
}

func TestGitOpsPRRejectsMissingContainerForNonScaleOperations(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)
	if _, err := runGitOpsPR(t, bareDir, branch, creds, "--operation", "bump-memory-limit"); err == nil {
		t.Fatal("expected bump-memory-limit without --container to be rejected")
	}
}

// TestGitOpsPRRecoversPullRequestAfterAmbiguousCreateFailure exercises the
// real recovery path end to end: the branch is really pushed to a real
// local bare repo, the first real HTTP call to the (fake) GitHub host is
// hijacked and dropped mid-request -- the exact failure mode where the
// client cannot tell whether the host actually created the pull request
// -- and the command must recover by finding it open before reporting a
// hard failure, rather than leaving the operator to guess or retry into
// a duplicate.
func TestGitOpsPRRecoversPullRequestAfterAmbiguousCreateFailure(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)

	postSeen := false
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			postSeen = true
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("httptest server does not support hijacking")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"number":77,"html_url":"https://github.test/acme/service/pull/77"}]`))
	}))
	defer host.Close()

	out, err := runGitOpsPRPush(t, bareDir, branch, creds,
		"--pr-owner", "acme", "--pr-repo", "service", "--pr-provider", "github", "--pr-host-url", host.URL)
	if err != nil {
		t.Fatalf("gitops-pr did not recover from an ambiguous create failure: %v\n%s", err, out.String())
	}
	if !postSeen {
		t.Fatal("expected a real create attempt before recovery")
	}
	if !bytes.Contains(out.Bytes(), []byte(`"pullRequestNumber": 77`)) || !bytes.Contains(out.Bytes(), []byte(`"https://github.test/acme/service/pull/77"`)) {
		t.Fatalf("expected the recovered pull request #77 in output, got:\n%s", out.String())
	}
}

// TestGitOpsPRReportsHardFailureWhenRecoveryFindsNothing is the negative
// case: an ambiguous create failure where the host genuinely never
// created anything must still surface as a hard, actionable failure --
// recovery must never manufacture success.
func TestGitOpsPRReportsHardFailureWhenRecoveryFindsNothing(t *testing.T) {
	bareDir, branch := seedGitOpsPRBareRepo(t)
	creds := writeTestCredentials(t)

	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("httptest server does not support hijacking")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer host.Close()

	out, err := runGitOpsPRPush(t, bareDir, branch, creds,
		"--pr-owner", "acme", "--pr-repo", "service", "--pr-provider", "github", "--pr-host-url", host.URL)
	if err == nil {
		t.Fatalf("expected a hard failure when recovery finds no existing pull request, got:\n%s", out.String())
	}
}
