package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/podlogs"
	"github.com/spf13/cobra"
)

// logsCommand fetches one Pod container's logs directly from the
// Kubernetes API (pods/log), bounded and sanitized -- see
// internal/podlogs's own doc comment for how this differs from (and
// does not replace) --loki-endpoint's separate, operator-deployed-
// backend log path elsewhere in this project.
func logsCommand(out io.Writer, cfg *config.Config, kubeconfig *string, inCluster, allowExec *bool) *cobra.Command {
	var container string
	var tailLines, sinceSeconds int64
	var previous bool
	cmd := &cobra.Command{Use: "logs pod", Short: "Fetch one container's current or previous logs via the Kubernetes API, bounded and sanitized", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if cfg.Namespace == "" {
			return fail(2, "logs requires an explicit --namespace (never all-namespaces)")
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
	cmd.Flags().StringVar(&container, "container", "", "Container name (required when the Pod has more than one)")
	cmd.Flags().Int64Var(&tailLines, "tail", podlogs.MaxTailLines, fmt.Sprintf("Most recent lines to fetch (1..%d)", podlogs.MaxTailLines))
	cmd.Flags().Int64Var(&sinceSeconds, "since", 0, fmt.Sprintf("Only lines newer than this many seconds ago (0..%d); 0 means no time floor", podlogs.MaxSinceSeconds))
	cmd.Flags().BoolVar(&previous, "previous", false, "Fetch the PRIOR terminated instance of this container (e.g. one that crashed) instead of the current one")
	return cmd
}
