package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/podlogs"
	"github.com/spf13/cobra"
)

// logsCommand fetches one Pod container's logs from the Kubernetes API
// (pods/log), bounded and sanitized; see internal/podlogs for how this
// relates to the --loki-endpoint path.
func logsCommand(out io.Writer, cfg *config.Config, kubeconfig *string, inCluster, allowExec *bool) *cobra.Command {
	var container string
	var tailLines, sinceSeconds int64
	var previous bool
	cmd := &cobra.Command{Use: "logs POD", Short: "Fetch one container's current or previous logs via the Kubernetes API, bounded and sanitized", Long: `Prints the logs of one container of one Pod, read through the
Kubernetes API like kubectl logs, limited to 2000 lines and 256 KiB.
Control characters are removed so log text cannot take over your
terminal. Secrets written in log lines are not redacted.

Use --previous to read the container instance that crashed. Nothing is
stored. For logs kept in Loki, use 'k8g query loki'.

logs needs one namespace (-n with a single name, not a list or -A) and
permission to get pods/log, which is separate from reading Pods.`,
		Example: `# Read the latest lines of a single-container Pod
k8g logs checkout-7d9f -n shop
# Read the crashed previous instance of container app
k8g logs checkout-7d9f -n shop --container app --previous
# Only the last 100 lines from the past 10 minutes
k8g logs checkout-7d9f -n shop --tail 100 --since 600`, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			if len(domain.SplitNamespaces(cfg.Namespace)) != 1 {
				return fail(2, "logs requires one explicit --namespace (never a list or all-namespaces)")
			}
			timeout, _ := time.ParseDuration(cfg.Timeout)
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			_, restCfg, _, err := collector.Connect(collector.Options{InCluster: *inCluster, Kubeconfig: *kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllowExecAuth: *allowExec, Timeout: timeout})
			if err != nil {
				return fail(1, err.Error())
			}
			text, err := podlogs.Fetch(ctx, restCfg, podlogs.Options{Namespace: cfg.Namespace, Pod: args[0], Container: container, TailLines: tailLines, SinceSeconds: sinceSeconds, Previous: previous})
			if err != nil {
				return fail(3, "cannot fetch logs: "+err.Error())
			}
			_, err = fmt.Fprint(out, text)
			return err
		}}
	cmd.Flags().StringVar(&container, "container", "", "Container to read; required when the Pod has more than one")
	cmd.Flags().Int64Var(&tailLines, "tail", podlogs.MaxTailLines, fmt.Sprintf("How many of the most recent lines to read (1-%d)", podlogs.MaxTailLines))
	cmd.Flags().Int64Var(&sinceSeconds, "since", 0, fmt.Sprintf("Only lines from the last N seconds (0-%d); 0: no time limit", podlogs.MaxSinceSeconds))
	cmd.Flags().BoolVar(&previous, "previous", false, "Read the previous, terminated instance of the container, such as one that crashed")
	return cmd
}
