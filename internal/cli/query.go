package cli

import (
	"encoding/json"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/grafana"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

func renderQueryResult(out io.Writer, output *string, result any) error {
	if *output == "yaml" {
		raw, err := json.Marshal(result)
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
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

// queryCommand is a read-only PromQL/LogQL query client against an
// operator-configured Prometheus/Loki server, distinct from this
// project's own metrics-serve (which EXPOSES its own scan results in
// Prometheus format, the opposite direction). Nothing returned by a query
// is ever executed; it is decoded into typed values and rendered.
func queryCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "query", Short: "Read-only queries against external observability backends"}
	var url, query, startStr, endStr string
	var step time.Duration
	var isRange bool
	promCmd := &cobra.Command{Use: "prometheus", Short: "Run a PromQL instant or range query", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if url == "" || query == "" {
			return fail(2, "query prometheus requires --url and --query")
		}
		client, err := prometheus.New(url, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		var result prometheus.Result
		if isRange {
			if startStr == "" || endStr == "" {
				return fail(2, "--range requires --start and --end (RFC3339)")
			}
			start, err := time.Parse(time.RFC3339, startStr)
			if err != nil {
				return fail(2, "invalid --start: "+err.Error())
			}
			end, err := time.Parse(time.RFC3339, endStr)
			if err != nil {
				return fail(2, "invalid --end: "+err.Error())
			}
			if step <= 0 {
				step = time.Minute
			}
			result, err = client.QueryRange(cmd.Context(), query, start, end, step)
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
		} else {
			var at time.Time
			if startStr != "" {
				at, err = time.Parse(time.RFC3339, startStr)
				if err != nil {
					return fail(2, "invalid --start: "+err.Error())
				}
			}
			result, err = client.Query(cmd.Context(), query, at)
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
		}
		return renderQueryResult(out, output, result)
	}}
	promCmd.Flags().StringVar(&url, "url", "", "Prometheus base URL, e.g. http://prometheus.monitoring.svc:9090")
	promCmd.Flags().StringVar(&query, "query", "", "PromQL expression")
	promCmd.Flags().BoolVar(&isRange, "range", false, "Run a range query (real time series) instead of an instant query")
	promCmd.Flags().StringVar(&startStr, "start", "", "RFC3339 timestamp: query time for an instant query, or range start for --range")
	promCmd.Flags().StringVar(&endStr, "end", "", "RFC3339 timestamp: range end (--range only)")
	promCmd.Flags().DurationVar(&step, "step", time.Minute, "Range query step (--range only)")
	var lokiURL, lokiQuery, lokiStartStr, lokiEndStr string
	var lokiStep time.Duration
	var lokiRange bool
	var lokiLimit int
	lokiCmd := &cobra.Command{Use: "loki", Short: "Run a LogQL instant or range query", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if lokiURL == "" || lokiQuery == "" {
			return fail(2, "query loki requires --url and --query")
		}
		client, err := loki.New(lokiURL, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		var result loki.Result
		if lokiRange {
			if lokiStartStr == "" || lokiEndStr == "" {
				return fail(2, "--range requires --start and --end (RFC3339)")
			}
			start, err := time.Parse(time.RFC3339, lokiStartStr)
			if err != nil {
				return fail(2, "invalid --start: "+err.Error())
			}
			end, err := time.Parse(time.RFC3339, lokiEndStr)
			if err != nil {
				return fail(2, "invalid --end: "+err.Error())
			}
			result, err = client.QueryRange(cmd.Context(), lokiQuery, start, end, lokiLimit, lokiStep)
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
		} else {
			var at time.Time
			if lokiStartStr != "" {
				at, err = time.Parse(time.RFC3339, lokiStartStr)
				if err != nil {
					return fail(2, "invalid --start: "+err.Error())
				}
			}
			result, err = client.Query(cmd.Context(), lokiQuery, lokiLimit, at)
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
		}
		return renderQueryResult(out, output, result)
	}}
	lokiCmd.Flags().StringVar(&lokiURL, "url", "", "Loki base URL, e.g. http://loki.logging.svc:3100")
	lokiCmd.Flags().StringVar(&lokiQuery, "query", "", "LogQL expression")
	lokiCmd.Flags().BoolVar(&lokiRange, "range", false, "Run a range query instead of an instant query")
	lokiCmd.Flags().StringVar(&lokiStartStr, "start", "", "RFC3339 timestamp: query time for an instant query, or range start for --range")
	lokiCmd.Flags().StringVar(&lokiEndStr, "end", "", "RFC3339 timestamp: range end (--range only)")
	lokiCmd.Flags().DurationVar(&lokiStep, "step", 0, "Range step, for LogQL metric queries only (--range only)")
	lokiCmd.Flags().IntVar(&lokiLimit, "limit", 100, "Maximum log entries/series to return")
	var grafanaURL, grafanaToken, dashboardQuery string
	var dashboardLimit int
	grafanaCmd := &cobra.Command{Use: "grafana", Short: "Read-only queries against an existing Grafana server (alert rule state, dashboard search)"}
	alertRulesCmd := &cobra.Command{Use: "alert-rules", Short: "List every Grafana-managed alert rule's current evaluation state", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if grafanaURL == "" {
			return fail(2, "query grafana requires --url")
		}
		client, err := grafana.New(grafanaURL, grafanaToken, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		rules, err := client.ListAlertRules(cmd.Context())
		if err != nil {
			return fail(1, "query failed: "+err.Error())
		}
		return renderQueryResult(out, output, rules)
	}}
	alertRulesCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. http://grafana.monitoring.svc:3000")
	alertRulesCmd.Flags().StringVar(&grafanaToken, "token", "", "Grafana service account token or API key (most deployments require one even for read-only access)")
	dashboardsCmd := &cobra.Command{Use: "dashboards", Short: "Search Grafana dashboards (same search Grafana's own UI uses)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if grafanaURL == "" {
			return fail(2, "query grafana requires --url")
		}
		client, err := grafana.New(grafanaURL, grafanaToken, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		hits, err := client.SearchDashboards(cmd.Context(), dashboardQuery, dashboardLimit)
		if err != nil {
			return fail(1, "query failed: "+err.Error())
		}
		type dashboardResult struct {
			UID         string   `json:"uid"`
			Title       string   `json:"title"`
			Link        string   `json:"link"`
			FolderTitle string   `json:"folderTitle,omitempty"`
			Tags        []string `json:"tags,omitempty"`
		}
		results := make([]dashboardResult, 0, len(hits))
		for _, h := range hits {
			results = append(results, dashboardResult{UID: h.UID, Title: h.Title, Link: grafana.DashboardLink(grafanaURL, h), FolderTitle: h.FolderTitle, Tags: h.Tags})
		}
		return renderQueryResult(out, output, results)
	}}
	dashboardsCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. http://grafana.monitoring.svc:3000")
	dashboardsCmd.Flags().StringVar(&grafanaToken, "token", "", "Grafana service account token or API key")
	dashboardsCmd.Flags().StringVar(&dashboardQuery, "query", "", "Dashboard title/tag search text; empty lists Grafana's own default ordering")
	dashboardsCmd.Flags().IntVar(&dashboardLimit, "limit", 20, "Maximum dashboards to return (capped at 100)")
	grafanaCmd.AddCommand(alertRulesCmd, dashboardsCmd)
	root.AddCommand(promCmd, lokiCmd, grafanaCmd)
	return root
}
