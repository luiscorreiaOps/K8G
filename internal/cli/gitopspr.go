package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"sigs.k8s.io/yaml"
)

// gitopsPRResult is what this command actually reports -- deliberately
// not internal/actionplan.Plan: that type is built for the direct
// cluster-write path (live UID/resourceVersion pinning, a signed
// approval, a server-side dry-run against the API server) and none of
// that applies here. The real approval gate for this path is the Git
// host's own pull-request review -- merging it is the human approval;
// this project adds no separate approval step of its own on top of that.
type gitopsPRResult struct {
	Target    domain.ResourceRef `json:"target"`
	Operation string             `json:"operation"`
	// BeforeReplicas/AfterReplicas (operation "scale" only) are the Git
	// manifest's OWN prior/new value (what the real diff/PR actually
	// shows) -- deliberately not the cluster's own currently-observed
	// replica count, which can legitimately differ (the live object may
	// have already drifted from what Git says, itself useful operator
	// context, not something to silently conflate with "what this PR
	// changes").
	BeforeReplicas int64 `json:"beforeReplicas,omitempty"`
	AfterReplicas  int64 `json:"afterReplicas,omitempty"`
	// ClusterObservedReplicas is the Bundle's own current desired replica
	// count for this Deployment, included only for that drift comparison.
	ClusterObservedReplicas int64 `json:"clusterObservedReplicas,omitempty"`
	// ContainerName (operations "fix-probe", "bump-memory-limit" and
	// "bump-cpu-request" only) is the one container the patch applies to.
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

// gitopsPROperations are the only operations this command accepts via
// --operation, mirroring exactly the set of imperative Build* operations
// internal/actionplan/plan.go denies for a GitOps-managed target and
// points at this command instead.
var gitopsPROperations = map[string]bool{
	"scale": true, "restart": true, "fix-probe": true,
	"bump-memory-limit": true, "bump-cpu-request": true,
}

func gitopsPRCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	var file, repoURL, repoPath, baseBranch, branch, credentialsFile, authorName, authorEmail, prOwner, prRepo, prHostURL, prProviderName, operation, container string
	var replicas int64
	var dryRun bool
	cmd := &cobra.Command{Use: "gitops-pr deployment/name", Short: "Draft a Git branch/commit, and optionally a pull request, for a GitOps-managed Deployment instead of a direct cluster patch", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
				// A timeout or lost response does not tell us whether the
				// host actually created the pull/merge request -- check
				// before reporting a hard failure, so a retry by the
				// caller does not end up creating a duplicate.
				var ambiguous *prprovider.AmbiguousError
				if errors.As(err, &ambiguous) {
					if finder, ok := provider.(prprovider.Finder); ok {
						if existing, found, findErr := finder.FindOpenPullRequest(cmd.Context(), prOwner, prRepo, branch); findErr == nil && found {
							pr, err = existing, nil
						}
					}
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
	cmd.Flags().StringVar(&file, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	cmd.Flags().StringVar(&operation, "operation", "scale", "Operation to draft: scale, restart, fix-probe, bump-memory-limit or bump-cpu-request")
	cmd.Flags().StringVar(&container, "container", "", "Target container name (required for fix-probe, bump-memory-limit and bump-cpu-request)")
	cmd.Flags().Int64Var(&replicas, "replicas", 0, "Desired replicas (operation scale only)")
	cmd.Flags().StringVar(&repoURL, "repo-url", "", "Git repository URL (https://... ), the same one your GitOps controller's Application/Kustomization already points at")
	cmd.Flags().StringVar(&repoPath, "repo-path", ".", "Subdirectory within the repo to search for the target manifest (e.g. your Argo CD Application's own spec.source.path)")
	cmd.Flags().StringVar(&baseBranch, "base-branch", "", "Branch to base the new commit on (your GitOps controller's own targetRevision)")
	cmd.Flags().StringVar(&branch, "branch", "", "New branch name; default k8g/<operation>-<name>-<unix-time>")
	cmd.Flags().StringVar(&credentialsFile, "credentials-file", "", "Private JSON file {\"username\":...,\"token\":...}: a Git host Personal Access Token with write access to exactly this one repository -- minted by you on your Git host, never by k8g")
	cmd.Flags().StringVar(&authorName, "author-name", "", "Real commit author name -- always you, the operator; k8g never attributes commits to itself")
	cmd.Flags().StringVar(&authorEmail, "author-email", "", "Real commit author email")
	cmd.Flags().StringVar(&prOwner, "pr-owner", "", "Git host repository owner; set with --pr-repo and --pr-host-url to also open a pull request")
	cmd.Flags().StringVar(&prRepo, "pr-repo", "", "Git host repository name")
	cmd.Flags().StringVar(&prProviderName, "pr-provider", "gitea", "Pull request API provider: gitea, github or gitlab")
	cmd.Flags().StringVar(&prHostURL, "pr-host-url", "", "Git host API base URL (GitHub: https://api.github.com; GitLab: https://gitlab.com/api/v4)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Patch and commit locally only; never push or open a pull request")
	return cmd
}

func renderGitOpsPR(out io.Writer, r gitopsPRResult, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "yaml" {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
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
