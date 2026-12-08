package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// loadAuditLog mirrors evidence.Load's symlink-rejection pattern: this
// project never follows a symlink supplied via a CLI flag for any file
// input.
func loadAuditLog(path string) ([]guardian.AuditEvent, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("audit log must be a regular file, not a symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events, truncated, err := guardian.ParseAuditLog(f)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("audit log exceeds the %d MiB / %d event bound; split or pre-filter it", guardian.MaxAuditBytes>>20, guardian.MaxAuditEvents)
	}
	return events, nil
}

func guardianCommand(out io.Writer, output *string) *cobra.Command {
	var before, after, auditLog string
	cmd := &cobra.Command{Use: "guardian", Short: "Compare two local evidence snapshots and/or analyze a local Kubernetes audit log for OBSERVATION-only risky-change signals; never blocks or mutates anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if before == "" && after == "" && auditLog == "" {
			return fail(2, "guardian requires --before and --after, --audit-log, or both")
		}
		if (before == "") != (after == "") {
			return fail(2, "--before and --after must be given together")
		}
		var signals []guardian.Signal
		if before != "" {
			b, err := evidence.Load(before)
			if err != nil {
				return fail(1, "cannot read before snapshot: "+err.Error())
			}
			a, err := evidence.Load(after)
			if err != nil {
				return fail(1, "cannot read after snapshot: "+err.Error())
			}
			snapshotSignals, err := guardian.Detect(b, a)
			if err != nil {
				return fail(2, err.Error())
			}
			signals = append(signals, snapshotSignals...)
		}
		if auditLog != "" {
			events, err := loadAuditLog(auditLog)
			if err != nil {
				return fail(1, "cannot read audit log: "+err.Error())
			}
			signals = append(signals, guardian.DetectFromAudit(events)...)
		}
		return renderGuardian(out, signals, *output)
	}}
	cmd.Flags().StringVar(&before, "before", "", "Earlier evidence bundle")
	cmd.Flags().StringVar(&after, "after", "", "Later evidence bundle (same cluster and namespace scope)")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Local Kubernetes audit.k8s.io/v1 newline-delimited JSON log file; detects RBAC rule changes, impersonation and exec/attach/port-forward")
	return cmd
}

func renderGuardian(out io.Writer, signals []guardian.Signal, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"signals": signals})
	}
	if format == "yaml" {
		raw, err := json.Marshal(map[string]any{"signals": signals})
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
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CATEGORY\tSTATUS\tRESOURCE\tEXPLANATION")
	for _, s := range signals {
		resource := "-/-/-"
		if s.Resource != nil {
			resource = fmt.Sprintf("%s/%s/%s", evidence.Safe(s.Resource.Kind), evidence.Safe(s.Resource.Namespace), evidence.Safe(s.Resource.Name))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Category, s.Status, resource, evidence.Safe(s.Explanation))
	}
	fmt.Fprintln(w, "Observation only: nothing here was blocked, denied or mutated.")
	return w.Flush()
}
