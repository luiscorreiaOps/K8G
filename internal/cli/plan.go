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

func planCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	cmd := &cobra.Command{Use: "plan", Short: "Create and inspect typed review drafts; never applies changes"}
	var file, export string
	var replicas int64
	scale := &cobra.Command{Use: "scale deployment/name", Short: "Draft a bounded +1 replica change for human review", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		parts := strings.Split(args[0], "/")
		if len(parts) != 2 || parts[0] != "deployment" || parts[1] == "" || !cmd.Flags().Changed("replicas") {
			return fail(2, "use deployment/name and explicit --replicas")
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
		p, err := actionplan.Build(b, parts[1], replicas, time.Now().UTC())
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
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
	cmd.AddCommand(scale, validate)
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
	if _, err := fmt.Fprintf(out, "Draft %s\nTarget: %s/%s/%s UID=%s resourceVersion=%s\nReplicas: %d -> %d\nExpires: %s\nExecution: not-authorized | server dry-run: not-performed\nRequired checks: %v\n", p.ID, evidence.Safe(p.Target.Kind), evidence.Safe(p.Target.Namespace), evidence.Safe(p.Target.Name), evidence.Safe(p.Target.UID), evidence.Safe(p.Target.ResourceVersion), p.BeforeReplicas, p.AfterReplicas, p.ExpiresAt.Format(time.RFC3339), p.RequiredChecks); err != nil {
		return err
	}
	if p.GitOpsManaged {
		_, err := fmt.Fprintln(out, "GitOps-managed: this target's labels match a known GitOps/Helm ownership key -- a direct imperative patch is likely to be reverted on the controller's next sync; prefer updating the Git source and letting it reconcile instead of applying this draft directly.")
		return err
	}
	return nil
}
