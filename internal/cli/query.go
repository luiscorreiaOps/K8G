package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/observability/grafana"
	"github.com/luiscorreiaOps/K8G/internal/observability/httpheaders"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// parseHeaders validates repeated "Key: Value" (or "Key=Value") --header
// flags, for compatible backends that need a scoping or auth header, such
// as the multi-tenant "X-Scope-OrgID" of Grafana Mimir and Loki. Errors
// name the header, never its value.
func parseHeaders(raw []string) (map[string]string, error) {
	return httpheaders.Parse("--header", raw)
}

// renderQueryResult writes result as indented JSON or as YAML. The data
// comes from an external backend (log lines, label values), so it must not
// drive the terminal: JSON keeps every value but escapes C1 controls and
// format characters such as U+202E as \uNNNN (encoding/json already
// escapes C0), and YAML, read by people, shows every control or format
// character as a visible escape (evidence.EscapeUnsafe).
func renderQueryResult(out io.Writer, output *string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if *output == "yaml" {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var v any
		if err = d.Decode(&v); err != nil {
			return err
		}
		if raw, err = json.Marshal(escapeStrings(v)); err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	var buf bytes.Buffer
	if err = json.Indent(&buf, raw, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err = out.Write(evidence.EscapeJSON(buf.Bytes()))
	return err
}

// escapeStrings applies evidence.EscapeUnsafe to every string (keys too)
// in a decoded JSON value.
func escapeStrings(v any) any {
	switch t := v.(type) {
	case string:
		return evidence.EscapeUnsafe(t)
	case []any:
		for i := range t {
			t[i] = escapeStrings(t[i])
		}
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[evidence.EscapeUnsafe(k)] = escapeStrings(x)
		}
		return m
	}
	return v
}

// queryCommand is a read-only PromQL/LogQL client for an operator-configured
// Prometheus/Loki server (metrics-serve is the opposite direction). Results
// are decoded into typed values and rendered, never executed.
func queryCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "query", Short: "Read-only queries against external observability backends"}
	var url, query, startStr, endStr string
	var step time.Duration
	var isRange bool
	var headerFlags []string
	promCmd := &cobra.Command{Use: "prometheus", Short: "Run a PromQL instant or range query", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if url == "" || query == "" {
			return fail(2, "query prometheus requires --url and --query")
		}
		client, err := prometheus.New(url, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(headerFlags); err != nil {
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
	promCmd.Flags().StringArrayVar(&headerFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable) -- e.g. a multi-tenant backend's X-Scope-OrgID")
	var lokiURL, lokiQuery, lokiStartStr, lokiEndStr string
	var lokiStep time.Duration
	var lokiRange bool
	var lokiLimit int
	var lokiHeaderFlags []string
	lokiCmd := &cobra.Command{Use: "loki", Short: "Run a LogQL instant or range query", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if lokiURL == "" || lokiQuery == "" {
			return fail(2, "query loki requires --url and --query")
		}
		client, err := loki.New(lokiURL, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(lokiHeaderFlags); err != nil {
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
				msg := "query failed: " + err.Error()
				if strings.Contains(err.Error(), "not supported as an instant query") {
					msg += " (log selectors need a time range: add --range --start <RFC3339> --end <RFC3339>)"
				}
				return fail(1, msg)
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
	lokiCmd.Flags().StringArrayVar(&lokiHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable) -- e.g. a multi-tenant backend's X-Scope-OrgID")
	var grafanaURL, grafanaToken, dashboardQuery string
	var dashboardLimit int
	var grafanaHeaderFlags []string
	grafanaCmd := &cobra.Command{Use: "grafana", Short: "Read-only queries against an existing Grafana server (alert rule state, dashboard search)"}
	alertRulesCmd := &cobra.Command{Use: "alert-rules", Short: "List every Grafana-managed alert rule's current evaluation state", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if grafanaURL == "" {
			return fail(2, "query grafana requires --url")
		}
		client, err := grafana.New(grafanaURL, grafanaToken, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(grafanaHeaderFlags); err != nil {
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
	alertRulesCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable)")
	dashboardsCmd := &cobra.Command{Use: "dashboards", Short: "Search Grafana dashboards (same search Grafana's own UI uses)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if grafanaURL == "" {
			return fail(2, "query grafana requires --url")
		}
		client, err := grafana.New(grafanaURL, grafanaToken, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(grafanaHeaderFlags); err != nil {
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
	dashboardsCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable)")
	datasourcesCmd := &cobra.Command{Use: "datasources", Short: "List every datasource Grafana itself knows about (UID, name, type)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if grafanaURL == "" {
			return fail(2, "query grafana requires --url")
		}
		client, err := grafana.New(grafanaURL, grafanaToken, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(grafanaHeaderFlags); err != nil {
			return fail(2, err.Error())
		}
		datasources, err := client.ListDatasources(cmd.Context())
		if err != nil {
			return fail(1, "query failed: "+err.Error())
		}
		return renderQueryResult(out, output, datasources)
	}}
	datasourcesCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. http://grafana.monitoring.svc:3000")
	datasourcesCmd.Flags().StringVar(&grafanaToken, "token", "", "Grafana service account token or API key")
	datasourcesCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable)")
	var dsUID, dsType, dsQuery string
	var dsLimit int
	queryDatasourceCmd := &cobra.Command{Use: "query-datasource", Short: "Run a query against one Grafana-managed datasource through Grafana's own datasource-proxy API, when the datasource is not otherwise directly reachable", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if grafanaURL == "" || dsUID == "" || dsQuery == "" {
			return fail(2, "query grafana query-datasource requires --url, --uid and --query")
		}
		gClient, err := grafana.New(grafanaURL, grafanaToken, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		extraHeaders, err := parseHeaders(grafanaHeaderFlags)
		if err != nil {
			return fail(2, err.Error())
		}
		proxyURL := gClient.ProxyURL(dsUID)
		headers := map[string]string{}
		for k, v := range extraHeaders {
			headers[k] = v
		}
		if grafanaToken != "" {
			headers["Authorization"] = "Bearer " + grafanaToken
		}
		switch dsType {
		case "loki":
			client, err := loki.New(proxyURL, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers
			result, err := client.Query(cmd.Context(), dsQuery, dsLimit, time.Time{})
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
			return renderQueryResult(out, output, result)
		case "prometheus":
			client, err := prometheus.New(proxyURL, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers
			result, err := client.Query(cmd.Context(), dsQuery, time.Time{})
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
			return renderQueryResult(out, output, result)
		default:
			return fail(2, "query grafana query-datasource requires --type loki or --type prometheus (see 'query grafana datasources' for each configured datasource's own type; no other type has a decoder in this project)")
		}
	}}
	queryDatasourceCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. http://grafana.monitoring.svc:3000")
	queryDatasourceCmd.Flags().StringVar(&grafanaToken, "token", "", "Grafana service account token or API key")
	queryDatasourceCmd.Flags().StringVar(&dsUID, "uid", "", "Target datasource UID, from 'query grafana datasources'")
	queryDatasourceCmd.Flags().StringVar(&dsType, "type", "", "Target datasource's own Grafana type: \"loki\" or \"prometheus\" (only these two have a decoder in this project)")
	queryDatasourceCmd.Flags().StringVar(&dsQuery, "query", "", "LogQL or PromQL expression, matching --type")
	queryDatasourceCmd.Flags().IntVar(&dsLimit, "limit", 100, "Maximum log entries/series to return (--type loki only)")
	queryDatasourceCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable)")
	grafanaCmd.AddCommand(alertRulesCmd, dashboardsCmd, datasourcesCmd, queryDatasourceCmd)
	var tempoURL, traceQL, tempoStartStr, tempoEndStr, traceID string
	var tempoLimit int
	var tempoHeaderFlags []string
	tempoCmd := &cobra.Command{Use: "tempo", Short: "Read-only queries against an existing Grafana Tempo server (trace search, trace by ID)"}
	searchCmd := &cobra.Command{Use: "search", Short: "Run a TraceQL search (e.g. '{}' for everything, '{resource.service.name=\"x\"}' scoped)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tempoURL == "" {
			return fail(2, "query tempo requires --url")
		}
		client, err := tempo.New(tempoURL, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(tempoHeaderFlags); err != nil {
			return fail(2, err.Error())
		}
		var start, end time.Time
		if tempoStartStr != "" {
			if start, err = time.Parse(time.RFC3339, tempoStartStr); err != nil {
				return fail(2, "invalid --start: "+err.Error())
			}
		}
		if tempoEndStr != "" {
			if end, err = time.Parse(time.RFC3339, tempoEndStr); err != nil {
				return fail(2, "invalid --end: "+err.Error())
			}
		}
		traces, err := client.Search(cmd.Context(), traceQL, start, end, tempoLimit)
		if err != nil {
			return fail(1, "query failed: "+err.Error())
		}
		return renderQueryResult(out, output, traces)
	}}
	searchCmd.Flags().StringVar(&tempoURL, "url", "", "Tempo base URL, e.g. http://tempo.tracing.svc:3200")
	searchCmd.Flags().StringVar(&traceQL, "query", "{}", "TraceQL expression")
	searchCmd.Flags().StringVar(&tempoStartStr, "start", "", "RFC3339 timestamp: search window start (omit for Tempo's own default lookback)")
	searchCmd.Flags().StringVar(&tempoEndStr, "end", "", "RFC3339 timestamp: search window end")
	searchCmd.Flags().IntVar(&tempoLimit, "limit", 20, "Maximum traces to return (capped at 200)")
	searchCmd.Flags().StringArrayVar(&tempoHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable)")
	traceCmd := &cobra.Command{Use: "trace", Short: "Fetch one full trace by ID", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tempoURL == "" || traceID == "" {
			return fail(2, "query tempo trace requires --url and --id")
		}
		client, err := tempo.New(tempoURL, 15*time.Second)
		if err != nil {
			return fail(2, err.Error())
		}
		if client.Headers, err = parseHeaders(tempoHeaderFlags); err != nil {
			return fail(2, err.Error())
		}
		result, err := client.TraceByID(cmd.Context(), traceID)
		if err != nil {
			return fail(1, "query failed: "+err.Error())
		}
		return renderQueryResult(out, output, result)
	}}
	traceCmd.Flags().StringVar(&tempoURL, "url", "", "Tempo base URL, e.g. http://tempo.tracing.svc:3200")
	traceCmd.Flags().StringVar(&traceID, "id", "", "Trace ID (hex, as returned by 'search')")
	traceCmd.Flags().StringArrayVar(&tempoHeaderFlags, "header", nil, "Extra request header \"Key: Value\" (repeatable)")
	tempoCmd.AddCommand(searchCmd, traceCmd)
	root.AddCommand(promCmd, lokiCmd, grafanaCmd, tempoCmd)
	return root
}
