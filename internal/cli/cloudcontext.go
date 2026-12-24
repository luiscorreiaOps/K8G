package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/cloudcontext"
	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/spf13/cobra"
)

func cloudContextCommand(out io.Writer, cfg *config.Config, kubeconfig *string, inCluster, allowExec *bool, output *string) *cobra.Command {
	return &cobra.Command{Use: "cloud-context", Short: "Best-effort cloud provider guess from Node providerID/labels only; not a validated native integration", Long: `Guesses which cloud provider the cluster runs on, with each Node's
region, instance type and architecture, from the Node's providerID and
well-known labels. Use it for quick context about an unfamiliar cluster.

It never calls a cloud API and is not a cloud integration, so treat the
answer as a hint. It needs permission to list Nodes, which are
cluster-wide, and never changes the cluster.`,
		Example: `# Guess the provider of the current cluster
k8g cloud-context
# For another kubeconfig context, as JSON
k8g cloud-context --context prod-eu -o json`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			timeout, _ := time.ParseDuration(cfg.Timeout)
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			client, _, _, err := collector.Connect(collector.Options{InCluster: *inCluster, Kubeconfig: *kubeconfig, Context: cfg.Context, AllowExecAuth: *allowExec, Timeout: timeout})
			if err != nil {
				return fail(1, err.Error())
			}
			report, err := cloudcontext.Detect(ctx, client)
			if err != nil {
				return fail(3, err.Error())
			}
			return renderCloudContext(out, report, *output)
		}}
}

func renderCloudContext(out io.Writer, r cloudcontext.Report, format string) error {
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
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "Detected provider(s): %v\n", r.Detected)
	fmt.Fprintln(w, "NODE\tPROVIDER\tREGION\tINSTANCE TYPE\tARCH")
	for _, n := range r.Nodes {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", n.Name, n.Provider, n.Region, n.InstanceType, n.Architecture)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	// The caveat is prose under the table, wrapped to the terminal.
	fmt.Fprintln(out)
	for _, l := range wrapWords(r.Disclaimer, doctorWidth(out)-1) {
		fmt.Fprintln(out, l)
	}
	return nil
}
