package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// canonicalKind maps the lowercase kind/name positional argument style this
// project uses everywhere else (e.g. "k8g diagnose deployment/checkout") to
// the exact capitalized Kind string actionplan.Build/BuildRestart requires
// (domain.ResourceRef.Kind is always populated with standard Kubernetes Kind
// casing, and actionplan.findTarget matches it exactly).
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
	scale := &cobra.Command{Use: "scale kind/name", Short: "Draft a bounded +1 replica change for human review", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
	scale.Flags().StringVar(&file, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	scale.Flags().StringVar(&export, "export", "", "Write draft to a new private JSON file")
	scale.Flags().Int64Var(&replicas, "replicas", 0, "Desired replicas; only current +1, up to 10")
	scale.Flags().StringVar(&incidentID, "incident-id", "", "Optional incidentstore incident ID this plan is meant to help resolve (advisory bookkeeping only)")
	var restartFile, restartExport, restartIncidentID string
	restart := &cobra.Command{Use: "restart kind/name", Short: "Draft a rolling-restart annotation bump for human review", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
	restart.Flags().StringVar(&restartFile, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	restart.Flags().StringVar(&restartExport, "export", "", "Write draft to a new private JSON file")
	restart.Flags().StringVar(&restartIncidentID, "incident-id", "", "Optional incidentstore incident ID this plan is meant to help resolve (advisory bookkeeping only)")
	var probeFile, probeExport, probeContainer, probeIncidentID string
	fixProbe := &cobra.Command{Use: "fix-probe kind/name", Short: "Draft a bounded +2 liveness probe failureThreshold increase for human review", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
	fixProbe.Flags().StringVar(&probeFile, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	fixProbe.Flags().StringVar(&probeExport, "export", "", "Write draft to a new private JSON file")
	fixProbe.Flags().StringVar(&probeContainer, "container", "", "Container name whose liveness probe failureThreshold to bump by +2 (up to a ceiling of 10)")
	fixProbe.Flags().StringVar(&probeIncidentID, "incident-id", "", "Optional incidentstore incident ID this plan is meant to help resolve (advisory bookkeeping only)")
	var memFile, memExport, memContainer, memIncidentID string
	bumpMemory := &cobra.Command{Use: "bump-memory-limit kind/name", Short: "Draft a bounded 1.5x memory-limit increase for human review (addresses an OOMKilled container)", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
	bumpMemory.Flags().StringVar(&memFile, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	bumpMemory.Flags().StringVar(&memExport, "export", "", "Write draft to a new private JSON file")
	bumpMemory.Flags().StringVar(&memContainer, "container", "", "Container name whose memory limit to bump by 1.5x (up to a ceiling of 4Gi)")
	bumpMemory.Flags().StringVar(&memIncidentID, "incident-id", "", "Optional incidentstore incident ID this plan is meant to help resolve (advisory bookkeeping only)")
	var cpuFile, cpuExport, cpuContainer, cpuIncidentID string
	bumpCPU := &cobra.Command{Use: "bump-cpu-request kind/name", Short: "Draft a bounded 1.5x CPU-request increase for human review (addresses CPU throttling/starvation)", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
	bumpCPU.Flags().StringVar(&cpuFile, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	bumpCPU.Flags().StringVar(&cpuExport, "export", "", "Write draft to a new private JSON file")
	bumpCPU.Flags().StringVar(&cpuContainer, "container", "", "Container name whose CPU request to bump by 1.5x (up to a ceiling of 8 cores)")
	bumpCPU.Flags().StringVar(&cpuIncidentID, "incident-id", "", "Optional incidentstore incident ID this plan is meant to help resolve (advisory bookkeeping only)")
	var validateFile string
	validate := &cobra.Command{Use: "validate", Short: "Validate draft integrity, constraints and expiry; does not approve", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if validateFile == "" {
			return fail(2, "plan validate requires --file")
		}
		p, err := actionplan.Load(validateFile, time.Now().UTC())
		if err != nil {
			return fail(3, "invalid draft: "+err.Error())
		}
		return renderPlan(out, p, *output)
	}}
	validate.Flags().StringVar(&validateFile, "file", "", "Draft plan JSON file")
	cmd.AddCommand(scale, restart, fixProbe, bumpMemory, bumpCPU, validate, gitopsPRCommand(out, output, collect))
	return cmd
}

func renderPlan(out io.Writer, p actionplan.Plan, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	if format == "yaml" {
		raw, err := json.Marshal(p)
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
	// A GitOps-managed target can never reach here: Build and Validate both
	// deny it outright (see internal/actionplan/plan.go) rather than just
	// warning, so p.GitOpsManaged is always false for any Plan this
	// renderer is ever actually called with.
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
	}
	_, err := fmt.Fprintf(out, "Draft %s (%s)\nTarget: %s/%s/%s UID=%s resourceVersion=%s\n%s\nExpires: %s\nExecution: not-authorized | server dry-run: not-performed\nRequired checks: %v\n", p.ID, p.Operation, evidence.Safe(p.Target.Kind), evidence.Safe(p.Target.Namespace), evidence.Safe(p.Target.Name), evidence.Safe(p.Target.UID), evidence.Safe(p.Target.ResourceVersion), effect, p.ExpiresAt.Format(time.RFC3339), p.RequiredChecks)
	return err
}
