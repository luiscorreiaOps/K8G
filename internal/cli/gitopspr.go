package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/gitops"
	"github.com/luiscorreiaOps/K8G/internal/gitops/gitea"
	githubprovider "github.com/luiscorreiaOps/K8G/internal/gitops/github"
	gitlabprovider "github.com/luiscorreiaOps/K8G/internal/gitops/gitlab"
	"github.com/luiscorreiaOps/K8G/internal/gitops/prprovider"
	"github.com/spf13/cobra"
)

// gitopsPRResult is reported instead of actionplan.Plan, whose live UID
// pinning, signed approval and server-side dry run belong to the direct
// cluster-write path. Here the approval gate is the Git host's pull-request
// review.
type gitopsPRResult struct {
	Target    domain.ResourceRef `json:"target"`
	Operation string             `json:"operation"`
	// BeforeReplicas/AfterReplicas (scale only) are the Git manifest's values
	// as shown in the diff, not the live replica count, which may have drifted.
	BeforeReplicas int64 `json:"beforeReplicas,omitempty"`
	AfterReplicas  int64 `json:"afterReplicas,omitempty"`
	// ClusterObservedReplicas is the Bundle's desired replica count, included
	// for drift comparison.
	ClusterObservedReplicas int64 `json:"clusterObservedReplicas,omitempty"`
	// ContainerName (fix-probe, bump-memory-limit and bump-cpu-request only)
	// is the container the patch applies to.
	ContainerName          string `json:"containerName,omitempty"`
	RestartedAt            string `json:"restartedAt,omitempty"`
	BeforeFailureThreshold int64  `json:"beforeFailureThreshold,omitempty"`
	AfterFailureThreshold  int64  `json:"afterFailureThreshold,omitempty"`
	BeforeMemoryLimit      string `json:"beforeMemoryLimit,omitempty"`
	AfterMemoryLimit       string `json:"afterMemoryLimit,omitempty"`
	BeforeCPURequest       string `json:"beforeCpuRequest,omitempty"`
	AfterCPURequest        string `json:"afterCpuRequest,omitempty"`
	RepoURL                string `json:"repoUrl"`
	Branch                 string `json:"branch"`
	BaseBranch             string `json:"baseBranch"`
	File                   string `json:"file"`
	CommitMessage          string `json:"commitMessage"`
	Pushed                 bool   `json:"pushed"`
	PullRequestURL         string `json:"pullRequestUrl,omitempty"`
	PullRequestNumber      int    `json:"pullRequestNumber,omitempty"`
}

// gitopsPROperations are the operations accepted via --operation: the
// imperative operations internal/actionplan denies for GitOps-managed
// targets.
var gitopsPROperations = map[string]bool{
	"scale": true, "restart": true, "fix-probe": true,
	"bump-memory-limit": true, "bump-cpu-request": true,
}

func gitopsPRCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	var file, repoURL, repoPath, baseBranch, branch, credentialsFile, authorName, authorEmail, prOwner, prRepo, prHostURL, prProviderName, operation, container string
	var replicas int64
	var dryRun bool
	cmd := &cobra.Command{Use: "gitops-pr deployment/name", Short: "Propose a GitOps Deployment fix as a commit or PR", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		parts := strings.Split(args[0], "/")
		if len(parts) != 2 || parts[0] != "deployment" || parts[1] == "" {
			return fail(2, "use deployment/name")
		}
		name := parts[1]
		if operation == "" {
			operation = "scale"
		}
		if !gitopsPROperations[operation] {
			return fail(2, "--operation must be one of: scale, restart, fix-probe, bump-memory-limit, bump-cpu-request")
		}
		switch operation {
		case "scale":
			if !cmd.Flags().Changed("replicas") {
				return fail(2, "operation scale requires explicit --replicas")
			}
			if replicas < 0 || replicas > 1000 {
				return fail(2, "replicas must be between 0 and 1000")
			}
		case "fix-probe", "bump-memory-limit", "bump-cpu-request":
			if container == "" {
				return fail(2, "operation "+operation+" requires --container")
			}
		}
		if repoURL == "" || baseBranch == "" || credentialsFile == "" || authorName == "" || authorEmail == "" {
			return fail(2, "gitops-pr requires --repo-url, --base-branch, --credentials-file, --author-name and --author-email")
		}
		for flag, raw := range map[string]string{"--repo-url": repoURL, "--pr-host-url": prHostURL} {
			if err := credentialTransportURL(raw); err != nil {
				return fail(2, flag+": "+err.Error())
			}
		}
		if (prOwner == "") != (prRepo == "") || (prOwner != "" && prHostURL == "") {
			return fail(2, "--pr-owner, --pr-repo and --pr-host-url must all be set together, or all omitted to only push the branch")
		}
		if prOwner != "" && prProviderName != "gitea" && prProviderName != "github" && prProviderName != "gitlab" {
			return fail(2, "--pr-provider must be gitea, github or gitlab")
		}
		var b domain.Bundle
		var err error
		if file != "" {
			b, err = evidence.Load(file)
		} else {
			b, err = collect(cmd.Context())
		}
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		namespace, before, labels, err := gitops.FindDeployment(b, name)
		if err != nil {
			return fail(3, err.Error())
		}
		if !domain.GitOpsManagedFromHashedLabels(labels) {
			return fail(3, "deployment "+name+" does not match a known GitOps/Helm ownership label key; use 'plan scale'/'plan restart'/'plan fix-probe'/'plan bump-memory-limit'/'plan bump-cpu-request' for a direct draft instead")
		}
		creds, err := gitops.LoadCredentials(credentialsFile)
		if err != nil {
			return fail(2, "cannot load gitops credentials: "+err.Error())
		}
		var provider prprovider.Provider
		if prOwner != "" {
			switch prProviderName {
			case "gitea":
				provider, err = gitea.New(prHostURL, creds.Token, 15*time.Second)
			case "github":
				provider, err = githubprovider.New(prHostURL, creds.Token, 15*time.Second)
			case "gitlab":
				provider, err = gitlabprovider.New(prHostURL, creds.Token, 15*time.Second)
			}
			if err != nil {
				return fail(2, err.Error())
			}
		}
		if branch == "" {
			branch = fmt.Sprintf("k8g/%s-%s-%d", operation, name, time.Now().UTC().Unix())
		}
		repo, err := gitops.Clone(repoURL, baseBranch, creds)
		if err != nil {
			return fail(1, "cannot clone repository: "+err.Error())
		}
		defer repo.Close()
		if err := repo.CreateBranch(branch); err != nil {
			return fail(1, "cannot create branch: "+err.Error())
		}
		searchDir := repo.Dir()
		if repoPath != "" && repoPath != "." {
			searchDir = searchDir + "/" + strings.TrimPrefix(repoPath, "/")
		}
		result := gitopsPRResult{
			Target:                  domain.ResourceRef{Kind: "Deployment", Namespace: namespace, Name: name},
			Operation:               operation,
			ClusterObservedReplicas: before,
			RepoURL:                 repoURL, Branch: branch, BaseBranch: baseBranch,
		}
		var message string
		switch operation {
		case "scale":
			patch, err := gitops.PatchReplicas(searchDir, "Deployment", namespace, name, replicas)
			if err != nil {
				return fail(3, "cannot patch manifest: "+err.Error())
			}
			message = fmt.Sprintf("Scale %s/%s to %d replicas", namespace, name, replicas)
			result.BeforeReplicas, result.AfterReplicas, result.File = patch.BeforeValue, patch.AfterValue, patch.File
		case "restart":
			restartedAt := time.Now().UTC().Format(time.RFC3339)
			patch, err := gitops.PatchRestart(searchDir, "Deployment", namespace, name, restartedAt)
			if err != nil {
				return fail(3, "cannot patch manifest: "+err.Error())
			}
			message = fmt.Sprintf("Restart %s/%s", namespace, name)
			result.RestartedAt, result.File = patch.RestartedAt, patch.File
		case "fix-probe":
			patch, err := gitops.PatchProbeFix(searchDir, "Deployment", namespace, name, container)
			if err != nil {
				return fail(3, "cannot patch manifest: "+err.Error())
			}
			message = fmt.Sprintf("Increase %s/%s container %s liveness failureThreshold to %d", namespace, name, container, patch.AfterFailureThreshold)
			result.ContainerName, result.File = patch.ContainerName, patch.File
			result.BeforeFailureThreshold, result.AfterFailureThreshold = patch.BeforeFailureThreshold, patch.AfterFailureThreshold
		case "bump-memory-limit":
			patch, err := gitops.PatchBumpMemoryLimit(searchDir, "Deployment", namespace, name, container)
			if err != nil {
				return fail(3, "cannot patch manifest: "+err.Error())
			}
			message = fmt.Sprintf("Bump %s/%s container %s memory limit to %s", namespace, name, container, patch.After)
			result.ContainerName, result.File = patch.ContainerName, patch.File
			result.BeforeMemoryLimit, result.AfterMemoryLimit = patch.Before, patch.After
		case "bump-cpu-request":
			patch, err := gitops.PatchBumpCPURequest(searchDir, "Deployment", namespace, name, container)
			if err != nil {
				return fail(3, "cannot patch manifest: "+err.Error())
			}
			message = fmt.Sprintf("Bump %s/%s container %s CPU request to %s", namespace, name, container, patch.After)
			result.ContainerName, result.File = patch.ContainerName, patch.File
			result.BeforeCPURequest, result.AfterCPURequest = patch.Before, patch.After
		}
		result.CommitMessage = message
		if err := repo.CommitAll(message, gitops.CommitAuthor{Name: authorName, Email: authorEmail}, time.Now().UTC()); err != nil {
			return fail(1, "cannot commit: "+err.Error())
		}
		if dryRun {
			return renderGitOpsPR(out, result, *output)
		}
		if err := repo.Push(branch); err != nil {
			return fail(1, "cannot push branch: "+err.Error())
		}
		result.Pushed = true
		if prOwner != "" {
			pr, err := provider.CreatePullRequest(cmd.Context(), prprovider.Request{Owner: prOwner, Repository: prRepo, Head: branch, Base: baseBranch, Title: message, Body: "Drafted by k8g (gitops-pr): a GitOps-managed Deployment cannot be patched directly, so this PR is the reviewable alternative. Merging it is the only thing that actually changes the live cluster, once your GitOps controller reconciles it."})
			if err != nil {
				// A timeout or lost response does not tell whether the request
				// was created; check before failing so a retry does not create
				// a duplicate.
				var ambiguous *prprovider.AmbiguousError
				unknown := errors.As(err, &ambiguous)
				if unknown {
					if finder, ok := provider.(prprovider.Finder); ok {
						existing, found, findErr := finder.FindOpenPullRequest(cmd.Context(), prOwner, prRepo, branch)
						switch {
						case findErr == nil && found:
							pr, err, unknown = existing, nil, false
						case findErr == nil:
							// The host answered and has no open pull request
							// for this branch: the creation definitely did
							// not take effect.
							unknown = false
						}
					}
				}
				if err != nil && unknown {
					// Neither the creation nor the lookup gave an answer, so
					// the pull request may exist. Saying "failed" here would
					// invite a retry that creates a duplicate.
					return fail(1, "branch "+branch+" pushed, but the pull request outcome is unknown ("+err.Error()+
						"): check the host for an open pull request from this branch before retrying, since a retry could create a duplicate")
				}
			}
			if err != nil {
				return fail(1, "branch pushed, but opening the pull request failed: "+err.Error())
			}
			result.PullRequestURL = pr.URL
			result.PullRequestNumber = pr.Number
		}
		return renderGitOpsPR(out, result, *output)
	}}
	cmd.Long = `Propose a fix for a Deployment managed by Argo CD or Flux as a change
in Git, where a direct cluster patch would be reverted by the controller.
K8G clones --repo-url at --base-branch, finds the Deployment's manifest
under --repo-path, makes the change, commits it on a new branch under your
name and pushes the branch. With --pr-owner, --pr-repo and --pr-host-url
it also opens a pull request.

The change is one of scale, restart, fix-probe, bump-memory-limit or
bump-cpu-request, bounded like the matching 'k8g plan' command, except
that scale accepts any count from 0 to 1000. The Deployment must carry a
GitOps or Helm ownership label; for other workloads use the direct plan
commands.

Nothing changes in the cluster until someone merges the change and the
controller syncs it. The Git token is read only from --credentials-file,
a private (0600) file holding a token you created for this one
repository; credentials in a URL are refused, and plain http is accepted
only for loopback hosts. Use --dry-run to see the commit without pushing.`
	cmd.Example = `# Commit a scale to 3 replicas without pushing anything
k8g plan gitops-pr deployment/checkout -n shop --replicas 3 \
  --repo-url https://github.com/acme/shop-deploy --base-branch main \
  --credentials-file ~/.k8g/git-token.json \
  --author-name "Ana Silva" --author-email ana@example.com --dry-run

# Push a memory limit raise and open a GitHub pull request
k8g plan gitops-pr deployment/checkout -n shop \
  --operation bump-memory-limit --container api \
  --repo-url https://github.com/acme/shop-deploy --base-branch main \
  --repo-path apps/shop --credentials-file ~/.k8g/git-token.json \
  --author-name "Ana Silva" --author-email ana@example.com \
  --pr-provider github --pr-host-url https://api.github.com \
  --pr-owner acme --pr-repo shop-deploy`
	cmd.Flags().StringVar(&file, "file", "", "Read the Deployment from a saved evidence bundle instead of the cluster")
	cmd.Flags().StringVar(&operation, "operation", "scale", "Change to make: scale, restart, fix-probe, bump-memory-limit or bump-cpu-request")
	cmd.Flags().StringVar(&container, "container", "", "Container to change; required for fix-probe, bump-memory-limit and bump-cpu-request")
	cmd.Flags().Int64Var(&replicas, "replicas", 0, "New replica count (0 to 1000); required for --operation scale")
	cmd.Flags().StringVar(&repoURL, "repo-url", "", "Git repository the GitOps controller syncs from; https (http only on loopback); required")
	cmd.Flags().StringVar(&repoPath, "repo-path", ".", "Repository folder to search for the Deployment manifest, e.g. the Argo CD source path")
	cmd.Flags().StringVar(&baseBranch, "base-branch", "", "Branch the GitOps controller syncs from; the new branch starts here (required)")
	cmd.Flags().StringVar(&branch, "branch", "", "Name of the new branch (default k8g/<operation>-<name>-<unix-time>)")
	cmd.Flags().StringVar(&credentialsFile, "credentials-file", "", "Private (0600) JSON file {\"username\",\"token\"}; scope the token to this repo; required")
	cmd.Flags().StringVar(&authorName, "author-name", "", "Your name as the commit author; K8G never commits under its own name (required)")
	cmd.Flags().StringVar(&authorEmail, "author-email", "", "Your email as the commit author (required)")
	cmd.Flags().StringVar(&prOwner, "pr-owner", "", "Repository owner or group; with --pr-repo and --pr-host-url also opens a pull request")
	cmd.Flags().StringVar(&prRepo, "pr-repo", "", "Repository name on the Git host; requires --pr-owner and --pr-host-url")
	cmd.Flags().StringVar(&prProviderName, "pr-provider", "gitea", "Git host type for the pull request: gitea, github or gitlab")
	cmd.Flags().StringVar(&prHostURL, "pr-host-url", "", "Git host API URL, e.g. https://api.github.com or https://gitlab.com/api/v4")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Commit in a temporary clone only; push nothing and open no pull request")
	return cmd
}

func renderGitOpsPR(out io.Writer, r gitopsPRResult, format string) error {
	if format == "json" {
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "yaml" {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw, err = safeYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	pushed := "not pushed (--dry-run)"
	if r.Pushed {
		pushed = "pushed"
	}
	pr := "none opened"
	if r.PullRequestURL != "" {
		pr = fmt.Sprintf("#%d %s", r.PullRequestNumber, r.PullRequestURL)
	}
	var change string
	switch r.Operation {
	case "restart":
		change = fmt.Sprintf("Deployment %s/%s: restart annotation set to %s in Git", evidence.Safe(r.Target.Namespace), evidence.Safe(r.Target.Name), r.RestartedAt)
	case "fix-probe":
		change = fmt.Sprintf("Deployment %s/%s container %s: liveness failureThreshold %d -> %d in Git", evidence.Safe(r.Target.Namespace), evidence.Safe(r.Target.Name), evidence.Safe(r.ContainerName), r.BeforeFailureThreshold, r.AfterFailureThreshold)
	case "bump-memory-limit":
		change = fmt.Sprintf("Deployment %s/%s container %s: memory limit %s -> %s in Git", evidence.Safe(r.Target.Namespace), evidence.Safe(r.Target.Name), evidence.Safe(r.ContainerName), r.BeforeMemoryLimit, r.AfterMemoryLimit)
	case "bump-cpu-request":
		change = fmt.Sprintf("Deployment %s/%s container %s: CPU request %s -> %s in Git", evidence.Safe(r.Target.Namespace), evidence.Safe(r.Target.Name), evidence.Safe(r.ContainerName), r.BeforeCPURequest, r.AfterCPURequest)
	default:
		drift := ""
		if r.ClusterObservedReplicas != r.BeforeReplicas {
			drift = fmt.Sprintf(" (cluster currently observed at %d, already drifted from Git)", r.ClusterObservedReplicas)
		}
		change = fmt.Sprintf("Deployment %s/%s: %d -> %d replicas in Git%s", evidence.Safe(r.Target.Namespace), evidence.Safe(r.Target.Name), r.BeforeReplicas, r.AfterReplicas, drift)
	}
	_, err := fmt.Fprintf(out, "%s\nFile: %s\nBranch: %s (base %s), %s\nPull request: %s\n", change, r.File, r.Branch, r.BaseBranch, pushed, pr)
	return err
}

// credentialTransportURL refuses URLs that would send the Git token in clear
// text or embed credentials: plain http is accepted only for loopback hosts.
// Local paths (no scheme) carry no credentials and are accepted.
func credentialTransportURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL")
	}
	if u.User != nil {
		return errors.New("credentials must come from --credentials-file, not the URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "", "https", "file":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("plain http would send the token in clear text; use https (http is accepted only for loopback hosts)")
	default:
		return fmt.Errorf("unsupported scheme %q; use https", u.Scheme)
	}
}
