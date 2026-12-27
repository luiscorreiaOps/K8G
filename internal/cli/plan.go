package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/spf13/cobra"
)

// canonicalKind maps the lowercase kind/name argument style (e.g.
// "deployment/checkout") to the Kubernetes Kind casing that actionplan
// matches exactly.
var canonicalKind = map[string]string{"deployment": "Deployment", "statefulset": "StatefulSet", "daemonset": "DaemonSet"}

func parseKindName(arg string) (kind, name string, err error) {
	parts := strings.Split(arg, "/")
	if len(parts) != 2 || parts[1] == "" {
		return "", "", fmt.Errorf("use kind/name")
	}
	kind, ok := canonicalKind[strings.ToLower(parts[0])]
	if !ok {
		return "", "", fmt.Errorf("unsupported kind %q: use deployment, statefulset or daemonset", parts[0])
	}
	return kind, parts[1], nil
}

func planCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	cmd := &cobra.Command{Use: "plan", Short: "Create and inspect typed review drafts; never applies changes"}
	var file, export, incidentID string
	var replicas int64
	scale := &cobra.Command{Use: "scale kind/name", Short: "Draft adding one replica to a Deployment or StatefulSet", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil || !cmd.Flags().Changed("replicas") {
			return fail(2, "use kind/name and explicit --replicas")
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
		p, err := actionplan.Build(b, kind, name, replicas, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		if incidentID != "" {
			p = actionplan.WithIncidentID(p, incidentID)
		}
		if export != "" {
			if err := actionplan.Save(export, p, time.Now().UTC()); err != nil {
				return fail(1, "cannot export plan: "+err.Error())
			}
		}
		return renderPlan(out, p, *output)
	}}
	scale.Flags().StringVar(&file, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	scale.Flags().StringVar(&export, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	scale.Flags().Int64Var(&replicas, "replicas", 0, "New replica count: exactly the current count plus one, at most 10; required")
	scale.Flags().StringVar(&incidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var restartFile, restartExport, restartIncidentID string
	restart := &cobra.Command{Use: "restart kind/name", Short: "Draft a rolling restart of a workload", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil {
			return fail(2, perr.Error())
		}
		var b domain.Bundle
		var err error
		if restartFile != "" {
			b, err = evidence.Load(restartFile)
		} else {
			b, err = collect(cmd.Context())
		}
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildRestart(b, kind, name, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		if restartIncidentID != "" {
			p = actionplan.WithIncidentID(p, restartIncidentID)
		}
		if restartExport != "" {
			if err := actionplan.Save(restartExport, p, time.Now().UTC()); err != nil {
				return fail(1, "cannot export plan: "+err.Error())
			}
		}
		return renderPlan(out, p, *output)
	}}
	restart.Flags().StringVar(&restartFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	restart.Flags().StringVar(&restartExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	restart.Flags().StringVar(&restartIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var probeFile, probeExport, probeContainer, probeIncidentID string
	fixProbe := &cobra.Command{Use: "fix-probe kind/name", Short: "Draft a +2 raise of a liveness probe failureThreshold", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil || probeContainer == "" {
			return fail(2, "use kind/name and explicit --container")
		}
		var b domain.Bundle
		var err error
		if probeFile != "" {
			b, err = evidence.Load(probeFile)
		} else {
			b, err = collect(cmd.Context())
		}
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildProbeFix(b, kind, name, probeContainer, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		if probeIncidentID != "" {
			p = actionplan.WithIncidentID(p, probeIncidentID)
		}
		if probeExport != "" {
			if err := actionplan.Save(probeExport, p, time.Now().UTC()); err != nil {
				return fail(1, "cannot export plan: "+err.Error())
			}
		}
		return renderPlan(out, p, *output)
	}}
	fixProbe.Flags().StringVar(&probeFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	fixProbe.Flags().StringVar(&probeExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	fixProbe.Flags().StringVar(&probeContainer, "container", "", "Container whose liveness failureThreshold is raised by 2 (at most 10); required")
	fixProbe.Flags().StringVar(&probeIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var memFile, memExport, memContainer, memIncidentID string
	bumpMemory := &cobra.Command{Use: "bump-memory-limit kind/name", Short: "Draft a 1.5x memory limit raise for one container", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil || memContainer == "" {
			return fail(2, "use kind/name and explicit --container")
		}
		var b domain.Bundle
		var err error
		if memFile != "" {
			b, err = evidence.Load(memFile)
		} else {
			b, err = collect(cmd.Context())
		}
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildBumpMemoryLimit(b, kind, name, memContainer, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		if memIncidentID != "" {
			p = actionplan.WithIncidentID(p, memIncidentID)
		}
		if memExport != "" {
			if err := actionplan.Save(memExport, p, time.Now().UTC()); err != nil {
				return fail(1, "cannot export plan: "+err.Error())
			}
		}
		return renderPlan(out, p, *output)
	}}
	bumpMemory.Flags().StringVar(&memFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	bumpMemory.Flags().StringVar(&memExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	bumpMemory.Flags().StringVar(&memContainer, "container", "", "Container whose memory limit is raised 1.5x (at most 4Gi); required")
	bumpMemory.Flags().StringVar(&memIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var cpuFile, cpuExport, cpuContainer, cpuIncidentID string
	bumpCPU := &cobra.Command{Use: "bump-cpu-request kind/name", Short: "Draft a 1.5x CPU request raise for one container", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil || cpuContainer == "" {
			return fail(2, "use kind/name and explicit --container")
		}
		var b domain.Bundle
		var err error
		if cpuFile != "" {
			b, err = evidence.Load(cpuFile)
		} else {
			b, err = collect(cmd.Context())
		}
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildBumpCPURequest(b, kind, name, cpuContainer, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		if cpuIncidentID != "" {
			p = actionplan.WithIncidentID(p, cpuIncidentID)
		}
		if cpuExport != "" {
			if err := actionplan.Save(cpuExport, p, time.Now().UTC()); err != nil {
				return fail(1, "cannot export plan: "+err.Error())
			}
		}
		return renderPlan(out, p, *output)
	}}
	bumpCPU.Flags().StringVar(&cpuFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	bumpCPU.Flags().StringVar(&cpuExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	bumpCPU.Flags().StringVar(&cpuContainer, "container", "", "Container whose CPU request is raised 1.5x (at most 8 cores); required")
	bumpCPU.Flags().StringVar(&cpuIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var cpuLimitFile, cpuLimitExport, cpuLimitContainer, cpuLimitIncidentID string
	bumpCPULimit := &cobra.Command{Use: "bump-cpu-limit kind/name", Short: "Draft a 1.5x CPU limit raise for one container", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil || cpuLimitContainer == "" {
			return fail(2, "use kind/name and explicit --container")
		}
		b, err := planSource(cmd.Context(), cpuLimitFile, collect)
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildBumpCPULimit(b, kind, name, cpuLimitContainer, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		if cpuLimitIncidentID != "" {
			p = actionplan.WithIncidentID(p, cpuLimitIncidentID)
		}
		if cpuLimitExport != "" {
			if err := actionplan.Save(cpuLimitExport, p, time.Now().UTC()); err != nil {
				return fail(1, "cannot export plan: "+err.Error())
			}
		}
		return renderPlan(out, p, *output)
	}}
	bumpCPULimit.Flags().StringVar(&cpuLimitFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	bumpCPULimit.Flags().StringVar(&cpuLimitExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	bumpCPULimit.Flags().StringVar(&cpuLimitContainer, "container", "", "Container whose CPU limit is raised 1.5x (at most 8 cores); required")
	bumpCPULimit.Flags().StringVar(&cpuLimitIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var memReqFile, memReqExport, memReqContainer, memReqIncidentID string
	bumpMemoryRequest := &cobra.Command{Use: "bump-memory-request kind/name", Short: "Draft a 1.5x memory request raise for one container", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		kind, name, perr := parseKindName(args[0])
		if perr != nil || memReqContainer == "" {
			return fail(2, "use kind/name and explicit --container")
		}
		b, err := planSource(cmd.Context(), memReqFile, collect)
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildBumpMemoryRequest(b, kind, name, memReqContainer, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		return finishPlan(out, p, memReqIncidentID, memReqExport, *output)
	}}
	bumpMemoryRequest.Flags().StringVar(&memReqFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	bumpMemoryRequest.Flags().StringVar(&memReqExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	bumpMemoryRequest.Flags().StringVar(&memReqContainer, "container", "", "Container whose memory request is raised 1.5x (at most 4Gi, never above its limit); required")
	bumpMemoryRequest.Flags().StringVar(&memReqIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var hpaFile, hpaExport, hpaIncidentID string
	raiseHPAMax := &cobra.Command{Use: "raise-hpa-max hpa/name", Short: "Draft a 25% maxReplicas raise for an HPA at its ceiling", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		parts := strings.Split(args[0], "/")
		if len(parts) != 2 || parts[1] == "" || (strings.ToLower(parts[0]) != "hpa" && strings.ToLower(parts[0]) != "horizontalpodautoscaler") {
			return fail(2, "use hpa/name")
		}
		b, err := planSource(cmd.Context(), hpaFile, collect)
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		p, err := actionplan.BuildRaiseHPAMax(b, parts[1], time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		return finishPlan(out, p, hpaIncidentID, hpaExport, *output)
	}}
	raiseHPAMax.Flags().StringVar(&hpaFile, "file", "", "Draft from a saved bundle at most 5 minutes old instead of reading the cluster")
	raiseHPAMax.Flags().StringVar(&hpaExport, "export", "", "Also save the plan to this new file (0600, never overwritten)")
	raiseHPAMax.Flags().StringVar(&hpaIncidentID, "incident-id", "", "Link the plan to this incident ID from 'k8g incidents --db'; bookkeeping only")
	var suggestFile string
	suggest := &cobra.Command{Use: "suggest", Short: "List plan commands that address current findings", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		b, err := planSource(cmd.Context(), suggestFile, collect)
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		suggestions := actionplan.Suggest(b, analyzers.Analyze(b).Findings)
		if *output == "json" {
			enc := json.NewEncoder(evidence.JSONWriter(out))
			enc.SetIndent("", "  ")
			return enc.Encode(suggestions)
		}
		if *output == "yaml" {
			raw, err := json.Marshal(suggestions)
			if err != nil {
				return err
			}
			if raw, err = safeYAML(raw); err != nil {
				return err
			}
			_, err = out.Write(raw)
			return err
		}
		if len(suggestions) == 0 {
			_, err = fmt.Fprintln(out, "No finding maps to a typed remediation operation.")
			return err
		}
		for _, s := range suggestions {
			target := strings.ToLower(s.Kind) + "/" + s.Name
			if s.Kind == "HorizontalPodAutoscaler" {
				target = "hpa/" + s.Name
			}
			command := "k8g plan " + s.Operation + " " + evidence.Safe(target)
			if s.ContainerName != "" {
				command += " --container " + evidence.Safe(s.ContainerName)
			}
			if _, err = fmt.Fprintf(out, "%s  (findings: %s)\n", command, strings.Join(s.FindingIDs, ", ")); err != nil {
				return err
			}
		}
		return nil
	}}
	suggest.Flags().StringVar(&suggestFile, "file", "", "Use a saved evidence bundle instead of reading the cluster")
	var validateFile string
	validate := &cobra.Command{Use: "validate", Short: "Check a saved plan's integrity, limits and expiry", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if validateFile == "" {
			return fail(2, "plan validate requires --file")
		}
		p, err := actionplan.Load(validateFile, time.Now().UTC())
		if err != nil {
			return fail(3, "invalid draft: "+err.Error())
		}
		return renderPlan(out, p, *output)
	}}
	validate.Flags().StringVar(&validateFile, "file", "", "Plan file saved with --export; required")
	cmd.Long = `Draft a small, bounded fix for a workload as a plan you can review:
one more replica, a rolling restart, a larger memory limit or CPU
request, a more tolerant liveness probe, or a higher HPA ceiling. A plan
shows the exact JSON Patch, the live state it was drafted from and the
checks it must pass before it may run.

Start with 'k8g plan suggest', which lists the plan commands that address
the current findings. Draft one, save it with --export, and check a saved
plan with 'k8g plan validate'. For a Deployment managed by Argo CD or
Flux, use 'k8g plan gitops-pr' to propose the change in Git instead.

Plans are drafted for one namespace: pass -n, or --file with a bundle
collected for one namespace with complete coverage.

Plan commands only read the cluster; they never change it. A plan expires
5 minutes after it is drafted and is executed only by 'k8g lab-remediate',
after a signed approval, on targets an operator allowlisted.

See docs/remediation-operations.md.`
	cmd.Example = `# See which plans would address the current findings in shop
k8g plan suggest -n shop

# Draft one more replica for checkout (it runs 2 today) and save it
k8g plan scale deployment/checkout --replicas 3 -n shop --export plan.json

# Re-check the saved plan before approving it
k8g plan validate --file plan.json`

	planNote := `

Nothing in the cluster changes. The plan expires 5 minutes after it is
drafted; save it with --export and run it only through 'k8g lab-remediate'
after a signed approval. See docs/remediation-operations.md.`
	scale.Long = `Draft a plan that adds exactly one replica to a Deployment or
StatefulSet. Give the new count with --replicas: it must be the current
count plus one, and at most 10. A workload managed by Argo CD or Flux is
refused; use 'k8g plan gitops-pr' for it.` + planNote
	scale.Example = `# Draft one more replica for checkout (it runs 2 today)
k8g plan scale deployment/checkout --replicas 3 -n shop

# Draft it and save the plan for approval
k8g plan scale deployment/checkout --replicas 3 -n shop --export plan.json

# Draft from a bundle saved by 'k8g scan --export' in the last 5 minutes
k8g plan scale statefulset/cart-db --replicas 2 --file shop-bundle.json`
	restart.Long = `Draft a rolling restart of a Deployment, StatefulSet or DaemonSet, the
same change 'kubectl rollout restart' makes: the pod template gets a new
restartedAt annotation, so pods are replaced gradually. Use it for pods
stuck in a bad state that a fresh start is known to clear.` + planNote
	restart.Example = `# Draft a rolling restart of checkout
k8g plan restart deployment/checkout -n shop

# Draft it and link it to an incident recorded by 'k8g incidents --db'
k8g plan restart deployment/checkout -n shop --incident-id inc-42`
	fixProbe.Long = `Draft a plan that raises one container's liveness probe
failureThreshold by 2 (to at most 10), so a slow but healthy container is
no longer killed by its own probe. Use it when 'k8g scan' reports
liveness probe failures and restarts for that container.` + planNote
	fixProbe.Example = `# Make the api container's liveness probe tolerate 2 more failures
k8g plan fix-probe deployment/checkout --container api -n shop

# Draft it and save the plan for approval
k8g plan fix-probe deployment/checkout --container api -n shop \
  --export plan.json`
	bumpMemory.Long = `Draft a plan that raises one container's memory limit by 1.5x (to at
most 4Gi). Use it for a container that was OOMKilled because it reached
its own memory limit. For a container without a memory limit, use
'k8g plan bump-memory-request' instead.` + planNote
	bumpMemory.Example = `# Give the api container 1.5x more memory limit after an OOMKill
k8g plan bump-memory-limit deployment/checkout --container api -n shop

# Draft it and save the plan for approval
k8g plan bump-memory-limit deployment/checkout --container api -n shop \
  --export plan.json`
	bumpCPU.Long = `Draft a plan that raises one container's CPU request by 1.5x (to at
most 8 cores). Use it for a container that is CPU-starved or throttled
because the scheduler reserves too little CPU for it.` + planNote
	bumpCPU.Example = `# Reserve 1.5x more CPU for the api container
k8g plan bump-cpu-request deployment/checkout --container api -n shop

# Draft it and save the plan for approval
k8g plan bump-cpu-request deployment/checkout --container api -n shop \
  --export plan.json`
	bumpMemoryRequest.Long = `Draft a plan that raises one container's memory request by 1.5x (to at
most 4Gi, and never above the container's memory limit). Use it for a
container that was OOMKilled without a memory limit: node memory pressure
killed it, and a larger request reserves memory for it on the node and
lowers its kill priority.` + planNote
	bumpMemoryRequest.Example = `# Reserve 1.5x more memory for the api container
k8g plan bump-memory-request deployment/checkout --container api -n shop

# Draft it and save the plan for approval
k8g plan bump-memory-request deployment/checkout --container api -n shop \
  --export plan.json`
	raiseHPAMax.Long = `Draft a plan that raises a HorizontalPodAutoscaler's maxReplicas by 25%
(rounded up, at least 1, to at most 50). Use it when the HPA is pinned at
its ceiling while load is still above target, so it cannot add the pods
it wants. Give the target as hpa/<name>.` + planNote
	raiseHPAMax.Example = `# Let the checkout HPA scale further
k8g plan raise-hpa-max hpa/checkout -n shop

# Draft it and save the plan for approval
k8g plan raise-hpa-max hpa/checkout -n shop --export plan.json`
	suggest.Long = `Run the analyzers and print, for each finding that a plan can address,
the ready-to-run 'k8g plan ...' command and the findings it addresses.
It drafts nothing and changes nothing: copy a command, review it and run
it to draft the plan.

See docs/remediation-operations.md.`
	suggest.Example = `# Suggest plans for the findings in shop
k8g plan suggest -n shop

# Suggest plans from a saved bundle, as JSON
k8g plan suggest --file shop-bundle.json -o json`
	validate.Long = `Load a plan saved with --export and check that it is intact, within its
operation's limits and not expired (plans live 5 minutes), then print it.
It does not approve the plan and does not contact the cluster; the live
state is re-checked when the plan is executed.`
	validate.Example = `# Check a saved plan and print it
k8g plan validate --file plan.json

# Print the checked plan as JSON
k8g plan validate --file plan.json -o json`
	cmd.AddCommand(scale, restart, fixProbe, bumpMemory, bumpCPU, bumpCPULimit, bumpMemoryRequest, raiseHPAMax, suggest, validate, gitopsPRCommand(out, output, collect))
	return cmd
}

func planSource(ctx context.Context, file string, collect func(context.Context) (domain.Bundle, error)) (domain.Bundle, error) {
	if file != "" {
		return evidence.Load(file)
	}
	return collect(ctx)
}

func finishPlan(out io.Writer, p actionplan.Plan, incidentID, export, format string) error {
	if incidentID != "" {
		p = actionplan.WithIncidentID(p, incidentID)
	}
	if export != "" {
		if err := actionplan.Save(export, p, time.Now().UTC()); err != nil {
			return fail(1, "cannot export plan: "+err.Error())
		}
	}
	return renderPlan(out, p, format)
}

func renderPlan(out io.Writer, p actionplan.Plan, format string) error {
	if format == "json" {
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	if format == "yaml" {
		raw, err := json.Marshal(p)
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
	// GitOps-managed targets never reach here: Build and Validate deny them,
	// so p.GitOpsManaged is always false.
	effect := fmt.Sprintf("Replicas: %d -> %d", p.BeforeReplicas, p.AfterReplicas)
	switch p.Operation {
	case "restart":
		effect = "Restart annotation: " + p.RestartedAt
	case "fix-probe":
		effect = fmt.Sprintf("Container %s liveness failureThreshold: %d -> %d", p.ContainerName, p.BeforeFailureThreshold, p.AfterFailureThreshold)
	case "bump-memory-limit":
		effect = fmt.Sprintf("Container %s memory limit: %s -> %s", p.ContainerName, p.BeforeMemoryLimit, p.AfterMemoryLimit)
	case "bump-cpu-request":
		effect = fmt.Sprintf("Container %s CPU request: %s -> %s", p.ContainerName, p.BeforeCPURequest, p.AfterCPURequest)
	case "bump-cpu-limit":
		effect = fmt.Sprintf("Container %s CPU limit: %s -> %s", p.ContainerName, p.BeforeCPULimit, p.AfterCPULimit)
	case "bump-memory-request":
		effect = fmt.Sprintf("Container %s memory request: %s -> %s", p.ContainerName, p.BeforeMemoryRequest, p.AfterMemoryRequest)
	case "raise-hpa-max":
		effect = fmt.Sprintf("HorizontalPodAutoscaler maxReplicas: %d -> %d", p.BeforeMaxReplicas, p.AfterMaxReplicas)
	}
	_, err := fmt.Fprintf(out, "Draft %s (%s)\nTarget: %s/%s/%s UID=%s resourceVersion=%s\n%s\nExpires: %s\nExecution: not-authorized | server dry-run: not-performed\nRequired checks: %v\n", p.ID, p.Operation, evidence.Safe(p.Target.Kind), evidence.Safe(p.Target.Namespace), evidence.Safe(p.Target.Name), evidence.Safe(p.Target.UID), evidence.Safe(p.Target.ResourceVersion), effect, p.ExpiresAt.Format(time.RFC3339), p.RequiredChecks)
	return err
}
