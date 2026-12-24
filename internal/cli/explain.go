package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
)

func writeEntry(out io.Writer, e knowledge.Entry) {
	fmt.Fprintln(out, e.Meaning)
	if len(e.Causes) > 0 {
		fmt.Fprintln(out, "Likely causes:")
		for _, c := range e.Causes {
			fmt.Fprintf(out, "  - %s\n", c)
		}
	}
	if e.Evidence != "" {
		fmt.Fprintf(out, "How to tell them apart: %s\n", e.Evidence)
	}
	if len(e.Checks) > 0 {
		fmt.Fprintln(out, "Checks:")
		for _, c := range e.Checks {
			fmt.Fprintf(out, "  - %s\n", c)
		}
	}
}

// readOnlyCommands returns kubectl commands that only read the resource a
// finding points at. Names come from collected evidence and are printed
// through evidence.Safe; Kubernetes object names cannot contain shell
// metacharacters, and a name that does is skipped.
func readOnlyCommands(rule string, r domain.ResourceRef) []string {
	if r.Kind == "" || r.Name == "" || !shellSafe(r.Kind) || !shellSafe(r.Name) || (r.Namespace != "" && !shellSafe(r.Namespace)) {
		return nil
	}
	ns := ""
	if r.Namespace != "" {
		ns = "-n " + r.Namespace + " "
	}
	kind := strings.ToLower(r.Kind)
	cmds := []string{
		fmt.Sprintf("kubectl %sdescribe %s/%s", ns, kind, r.Name),
		fmt.Sprintf("kubectl %sget events --field-selector involvedObject.name=%s --sort-by=.lastTimestamp", ns, r.Name),
	}
	if kind == "pod" && (strings.HasPrefix(rule, "pod.crash") || rule == "pod.oom-killed" || strings.Contains(rule, "init")) {
		cmds = append(cmds, fmt.Sprintf("kubectl %slogs %s --previous --all-containers --tail=50", ns, r.Name))
	}
	if kind == "deployment" || kind == "statefulset" || kind == "daemonset" {
		cmds = append(cmds, fmt.Sprintf("kubectl %srollout history %s/%s", ns, kind, r.Name))
	}
	return cmds
}

func shellSafe(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return s != ""
}

func resourceLabel(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return evidence.Safe(r.Kind + "/" + r.Name)
	}
	return evidence.Safe(r.Kind + "/" + r.Namespace + "/" + r.Name)
}

// explainCommand prints the knowledge pack note for one rule, or lists every
// rule with its one-line meaning.
func explainCommand(out io.Writer, output *string) *cobra.Command {
	return &cobra.Command{
		Use:   "explain [RULE]",
		Short: "Explain a finding rule in plain language: what it means, likely causes and read-only checks (knowledge pack " + knowledge.Ref() + ")",
		Long: `Explains a finding rule in plain language: what it means, its
likely causes and read-only checks you can run to confirm it. Without a
rule, lists every rule with a one-line meaning. The rule is the name
beside each finding in scan output, such as pod.crash-loop.

The notes come from K8G's built-in knowledge pack (` + knowledge.Ref() + `) and
work offline. scan --explain prints the same notes under each finding.`,
		Example: `# List every rule with its meaning
k8g explain
# Explain one rule
k8g explain pod.crash-loop
# Print a note as JSON
k8g explain pod.oom-killed -o json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				pack, err := knowledge.Default()
				if err != nil {
					return fail(1, "cannot load the knowledge pack: "+err.Error())
				}
				sorted := append([]knowledge.Entry(nil), pack.Entries...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i].Rule < sorted[j].Rule })
				switch *output {
				case "json", "yaml":
					return writeStructured(out, *output, sorted)
				}
				w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
				fmt.Fprintln(w, "RULE\tMEANING")
				for _, e := range sorted {
					fmt.Fprintf(w, "%s\t%s\n", e.Rule, e.Meaning)
				}
				return w.Flush()
			}
			entry, ok := knowledge.Lookup(args[0])
			if !ok {
				return fail(2, fmt.Sprintf("no note for rule %q; 'k8g explain' lists every rule", evidence.Safe(args[0])))
			}
			switch *output {
			case "json", "yaml":
				return writeStructured(out, *output, entry)
			}
			fmt.Fprintf(out, "=== %s ===\n", entry.Rule)
			writeEntry(out, entry)
			return nil
		},
	}
}

func writeStructured(out io.Writer, format string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if format == "yaml" {
		if raw, err = yaml.JSONToYAML(raw); err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", raw)
	return err
}
