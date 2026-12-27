package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/observability/grafana"
	"github.com/luiscorreiaOps/K8G/internal/observability/httpheaders"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/pyroscope"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// parseHeaders validates repeated "Key: Value" (or "Key=Value") --header
// flags and the lines of --header-file, for compatible backends that need
// a scoping or auth header, such as the multi-tenant "X-Scope-OrgID" of
// Grafana Mimir and Loki. A credential header (Authorization, an API key or
// token) is accepted only from the file. Errors name the header, never its
// value.
func parseHeaders(raw []string, file string) (map[string]string, error) {
	return httpheaders.Load("--header", raw, file)
}

// usageQueryHeader and usageQueryHeaderFile describe the header flags of
// every query subcommand.
const (
	usageQueryHeader     = "Extra \"Key: Value\" request header, such as X-Scope-OrgID; repeatable. Credential headers (Authorization, API keys, tokens) are refused here: use --header-file"
	usageQueryHeaderFile = "File of \"Key: Value\" header lines, for credential headers; mode 0600 or 0440, never logged"
)

// renderQueryResult writes result as indented JSON or as YAML. The data
// comes from an external backend (log lines, label values), so it must not
// drive the terminal: see safeYAML and evidence.EscapeJSON.
func renderQueryResult(out io.Writer, output *string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if *output == "yaml" {
		if raw, err = safeYAML(raw); err != nil {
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

// safeYAML converts a JSON document to YAML for people to read. Every
// control or format character in a string (keys too), such as U+202E or a
// C1 control, becomes a visible escape (evidence.EscapeUnsafe): the YAML
// encoder would refuse some of them and pass others to the terminal.
// Numbers keep their exact JSON text.
func safeYAML(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(escapeStrings(v))
	if err != nil {
		return nil, err
	}
	return yaml.JSONToYAML(raw)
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
func queryCommand(out io.Writer, output *string, cfg *config.Config) *cobra.Command {
	root := &cobra.Command{
		Use:   "query",
		Short: "Read-only queries against external observability backends",
		Long: `Runs one read-only query against a Prometheus, Loki, Tempo or
Grafana server that you name with --url, and prints the result as JSON
(or YAML with -o yaml). Use it to look at metrics, logs or traces next
to K8G's findings without leaving the terminal.

Queries are sent as you write them and nothing is stored. Text from the
backend is escaped so it cannot take over your terminal, and an error
from the backend is shown as its HTTP status and a short reason, never
its whole body. For a server that needs a tenant header, add --header
"Key: Value". Credential headers (Authorization, API keys, tokens) go in
a file named by --header-file, since flag values are visible to other
users of this machine.

A token or credential header is never sent over plain http, except to a
loopback address (a port-forward, say): use an https:// URL. When a mesh
sidecar or a proxy encrypts the traffic, declare it with
--allow-plaintext-credentials (or query.plaintextCredentials: "allowed"
in --config); the flag and the file must agree.`,
		Example: `# Which targets of namespace shop are up, right now
k8g query prometheus --url https://prometheus:9090 --query 'up{namespace="shop"}'
# Error lines of the checkout app
k8g query loki --url https://loki:3100 --query '{app="checkout"} |= "error"'
# Grafana alert rules and their state
k8g query grafana alert-rules --url https://grafana.example.com --token-env GRAFANA_TOKEN
# Recent traces of the checkout service
k8g query tempo search --url https://tempo:3200 --query '{resource.service.name="checkout"}'`,
	}
	var plain plaintextCredentials
	plain.register(root.PersistentFlags())
	// credentialsOverHTTP refuses credential headers over plain http to a
	// host that is not loopback, unless declared (plaintextCredentials).
	credentialsOverHTTP := func(cmd *cobra.Command, rawURL string, headers map[string]string) error {
		return plain.check(cmd, cfg, logFor(cmd, "query"), rawURL, "a credential header", hasCredentialHeader(headers))
	}
	var url, query, startStr, endStr string
	var step time.Duration
	var isRange bool
	var headerFlags []string
	var headerFile string
	promCmd := &cobra.Command{Use: "prometheus", Short: "Run a PromQL query, at one moment or over a time range", Long: `Runs one PromQL query against a Prometheus-compatible server (Prometheus,
Thanos, Mimir) and prints the result as JSON. Without --range you get
the value at one moment: now, or --start. With --range you get a time
series from --start to --end, one point per --step.`,
		Example: `# Memory use of each Pod in namespace shop, right now
k8g query prometheus --url https://prometheus:9090 --query 'sum by (pod) (container_memory_working_set_bytes{namespace="shop"})'
# Targets up between 10:00 and 11:00 UTC, one point every 5 minutes
k8g query prometheus --url https://prometheus:9090 --query up --range --step 5m --start 2026-01-15T10:00:00Z --end 2026-01-15T11:00:00Z
# Send a tenant header to Mimir
k8g query prometheus --url https://mimir:8080/prometheus --query up --header "X-Scope-OrgID: team-shop"`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if url == "" || query == "" {
				return fail(2, "query prometheus requires --url and --query")
			}
			client, err := prometheus.New(url, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			if client.Headers, err = parseHeaders(headerFlags, headerFile); err != nil {
				return fail(2, err.Error())
			}
			if err := credentialsOverHTTP(cmd, url, client.Headers); err != nil {
				return err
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
	promCmd.Flags().StringVar(&url, "url", "", "Prometheus base URL, e.g. https://prometheus.monitoring.svc:9090 (required)")
	promCmd.Flags().StringVar(&query, "query", "", "PromQL expression to run (required)")
	promCmd.Flags().BoolVar(&isRange, "range", false, "Return a time series from --start to --end instead of one value")
	promCmd.Flags().StringVar(&startStr, "start", "", "Time of the query, or start of --range, as RFC3339 (2026-01-15T10:00:00Z)")
	promCmd.Flags().StringVar(&endStr, "end", "", "End of --range, as RFC3339")
	promCmd.Flags().DurationVar(&step, "step", time.Minute, "Time between points of --range")
	promCmd.Flags().StringArrayVar(&headerFlags, "header", nil, usageQueryHeader)
	promCmd.Flags().StringVar(&headerFile, "header-file", "", usageQueryHeaderFile)
	var lokiURL, lokiQuery, lokiStartStr, lokiEndStr string
	var lokiStep time.Duration
	var lokiRange bool
	var lokiLimit int
	var lokiHeaderFlags []string
	var lokiHeaderFile string
	lokiCmd := &cobra.Command{Use: "loki", Short: "Run a LogQL query, at one moment or over a time range", Long: `Runs one LogQL query against Loki and prints the log lines or series
as JSON. With --range you get the entries from --start to --end;
without it, the query is evaluated at one moment (now, or --start),
which Loki supports for metric queries such as count_over_time.`,
		Example: `# Error lines of the checkout app between 10:00 and 11:00 UTC
k8g query loki --url https://loki:3100 --query '{app="checkout"} |= "error"' --range --start 2026-01-15T10:00:00Z --end 2026-01-15T11:00:00Z
# Count error lines per Pod over the last 5 minutes
k8g query loki --url https://loki:3100 --query 'sum by (pod) (count_over_time({namespace="shop"} |= "error" [5m]))'
# Send a tenant header
k8g query loki --url https://loki:3100 --query 'count_over_time({namespace="shop"}[5m])' --header "X-Scope-OrgID: team-shop"`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if lokiURL == "" || lokiQuery == "" {
				return fail(2, "query loki requires --url and --query")
			}
			client, err := loki.New(lokiURL, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			if client.Headers, err = parseHeaders(lokiHeaderFlags, lokiHeaderFile); err != nil {
				return fail(2, err.Error())
			}
			if err := credentialsOverHTTP(cmd, lokiURL, client.Headers); err != nil {
				return err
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
	lokiCmd.Flags().StringVar(&lokiURL, "url", "", "Loki base URL, e.g. https://loki.logging.svc:3100 (required)")
	lokiCmd.Flags().StringVar(&lokiQuery, "query", "", "LogQL expression to run (required)")
	lokiCmd.Flags().BoolVar(&lokiRange, "range", false, "Return entries from --start to --end instead of one moment")
	lokiCmd.Flags().StringVar(&lokiStartStr, "start", "", "Time of the query, or start of --range, as RFC3339 (2026-01-15T10:00:00Z)")
	lokiCmd.Flags().StringVar(&lokiEndStr, "end", "", "End of --range, as RFC3339")
	lokiCmd.Flags().DurationVar(&lokiStep, "step", 0, "Time between points of a --range metric query")
	lokiCmd.Flags().IntVar(&lokiLimit, "limit", 100, "Most log entries or series to return")
	lokiCmd.Flags().StringArrayVar(&lokiHeaderFlags, "header", nil, usageQueryHeader)
	lokiCmd.Flags().StringVar(&lokiHeaderFile, "header-file", "", usageQueryHeaderFile)
	var grafanaURL, dashboardQuery string
	var dashboardLimit int
	var grafanaHeaderFlags []string
	var grafanaHeaderFile string
	var grafanaAuth secretFlags
	// grafanaClient checks the URL, token and headers shared by the
	// grafana subcommands and returns a client for them.
	grafanaClient := func(cmd *cobra.Command) (*grafana.Client, error) {
		if grafanaURL == "" {
			return nil, fail(2, "query grafana requires --url")
		}
		token, err := grafanaAuth.resolve(logFor(cmd, "query"))
		if err != nil {
			return nil, err
		}
		headers, err := parseHeaders(grafanaHeaderFlags, grafanaHeaderFile)
		if err != nil {
			return nil, fail(2, err.Error())
		}
		what := "a credential header"
		if token != "" {
			what = "the token"
		}
		if err := plain.check(cmd, cfg, logFor(cmd, "query"), grafanaURL, what, token != "" || hasCredentialHeader(headers)); err != nil {
			return nil, err
		}
		client, err := grafana.New(grafanaURL, token, 15*time.Second)
		if err != nil {
			return nil, fail(2, err.Error())
		}
		client.Headers = headers
		return client, nil
	}
	grafanaCmd := &cobra.Command{
		Use:   "grafana",
		Short: "Read alert rules, dashboards and datasources from Grafana",
		Long: `Reads from an existing Grafana server: the state of its alert rules,
its dashboards and its datasources, and runs queries through a
datasource that Grafana can reach but you cannot. Everything is
read-only.

Most Grafana servers need a token even for reading: create a service
account with the Viewer role and pass its token with --token-env (the
name of an environment variable holding it) or --token-file (a file only
you can read, chmod 600, or a mounted Kubernetes Secret). --token <value>
still works, with a warning: the value is visible to other users of this
machine and stays in your shell history. A token is never sent over
plain http, except to a loopback address or with
--allow-plaintext-credentials.`,
		Example: `# Which alert rules are firing?
k8g query grafana alert-rules --url https://grafana.example.com --token-env GRAFANA_TOKEN
# Find dashboards about checkout
k8g query grafana dashboards --url https://grafana.example.com --token-env GRAFANA_TOKEN --query checkout`,
	}
	alertRulesCmd := &cobra.Command{Use: "alert-rules", Short: "List Grafana alert rules and their current state", Long: `Lists every alert rule managed by Grafana with its current state,
(firing, pending or inactive) and health (ok, error or nodata). Read-only.`,
		Example: `# List alert rules and their state
k8g query grafana alert-rules --url https://grafana.example.com --token-env GRAFANA_TOKEN
# As YAML
k8g query grafana alert-rules --url https://grafana.example.com --token-env GRAFANA_TOKEN -o yaml`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			client, err := grafanaClient(cmd)
			if err != nil {
				return err
			}
			rules, err := client.ListAlertRules(cmd.Context())
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
			return renderQueryResult(out, output, rules)
		}}
	alertRulesCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. https://grafana.monitoring.svc:3000 (required)")
	grafanaAuth.register(alertRulesCmd)
	alertRulesCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, usageQueryHeader)
	alertRulesCmd.Flags().StringVar(&grafanaHeaderFile, "header-file", "", usageQueryHeaderFile)
	dashboardsCmd := &cobra.Command{Use: "dashboards", Short: "Search Grafana dashboards by title or tag", Long: `Searches Grafana dashboards the way Grafana's own search box does and
prints each match with its title, folder, tags and link. Read-only.`,
		Example: `# Find dashboards about checkout
k8g query grafana dashboards --url https://grafana.example.com --token-env GRAFANA_TOKEN --query checkout
# List the first 50 dashboards
k8g query grafana dashboards --url https://grafana.example.com --token-env GRAFANA_TOKEN --limit 50`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			client, err := grafanaClient(cmd)
			if err != nil {
				return err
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
	dashboardsCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. https://grafana.monitoring.svc:3000 (required)")
	grafanaAuth.register(dashboardsCmd)
	dashboardsCmd.Flags().StringVar(&dashboardQuery, "query", "", "Text to search for in titles and tags; empty lists all dashboards")
	dashboardsCmd.Flags().IntVar(&dashboardLimit, "limit", 20, "Most dashboards to return (up to 100)")
	dashboardsCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, usageQueryHeader)
	dashboardsCmd.Flags().StringVar(&grafanaHeaderFile, "header-file", "", usageQueryHeaderFile)
	datasourcesCmd := &cobra.Command{Use: "datasources", Short: "List Grafana datasources with their UID and type", Long: `Lists every datasource configured in Grafana with its UID, name and
type. Use the UID and type with 'k8g query grafana query-datasource'.`,
		Example: `# List datasources
k8g query grafana datasources --url https://grafana.example.com --token-env GRAFANA_TOKEN
# As YAML
k8g query grafana datasources --url https://grafana.example.com --token-env GRAFANA_TOKEN -o yaml`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			client, err := grafanaClient(cmd)
			if err != nil {
				return err
			}
			datasources, err := client.ListDatasources(cmd.Context())
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
			return renderQueryResult(out, output, datasources)
		}}
	datasourcesCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. https://grafana.monitoring.svc:3000 (required)")
	grafanaAuth.register(datasourcesCmd)
	datasourcesCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, usageQueryHeader)
	datasourcesCmd.Flags().StringVar(&grafanaHeaderFile, "header-file", "", usageQueryHeaderFile)
	var dsUID, dsType, dsQuery string
	var dsLimit int
	queryDatasourceCmd := &cobra.Command{Use: "query-datasource", Short: "Query a Loki or Prometheus datasource through Grafana", Long: `Runs one instant LogQL or PromQL query through Grafana, against a Loki
or Prometheus datasource that Grafana can reach but you cannot reach
directly. Find the datasource UID and type with
'k8g query grafana datasources'. Read-only.`,
		Example: `# Find the UID of the Prometheus datasource
k8g query grafana datasources --url https://grafana.example.com --token-env GRAFANA_TOKEN
# Query it through Grafana
k8g query grafana query-datasource --url https://grafana.example.com --token-env GRAFANA_TOKEN --uid P1809F7CD0C75ACF3 --type prometheus --query 'up{namespace="shop"}'
# Count error lines through a Loki datasource
k8g query grafana query-datasource --url https://grafana.example.com --token-env GRAFANA_TOKEN --uid loki-main --type loki --query 'count_over_time({namespace="shop"} |= "error" [5m])'`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if grafanaURL == "" || dsUID == "" || dsQuery == "" {
				return fail(2, "query grafana query-datasource requires --url, --uid and --query")
			}
			gClient, err := grafanaClient(cmd)
			if err != nil {
				return err
			}
			proxyURL := gClient.ProxyURL(dsUID)
			headers := map[string]string{}
			for k, v := range gClient.Headers {
				headers[k] = v
			}
			if gClient.Token != "" {
				headers["Authorization"] = "Bearer " + gClient.Token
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
	queryDatasourceCmd.Flags().StringVar(&grafanaURL, "url", "", "Grafana base URL, e.g. https://grafana.monitoring.svc:3000 (required)")
	grafanaAuth.register(queryDatasourceCmd)
	queryDatasourceCmd.Flags().StringVar(&dsUID, "uid", "", "Datasource UID, from 'query grafana datasources' (required)")
	queryDatasourceCmd.Flags().StringVar(&dsType, "type", "", "Datasource type: loki or prometheus")
	queryDatasourceCmd.Flags().StringVar(&dsQuery, "query", "", "LogQL or PromQL expression, matching --type (required)")
	queryDatasourceCmd.Flags().IntVar(&dsLimit, "limit", 100, "Most log entries or series to return (loki only)")
	queryDatasourceCmd.Flags().StringArrayVar(&grafanaHeaderFlags, "header", nil, usageQueryHeader)
	queryDatasourceCmd.Flags().StringVar(&grafanaHeaderFile, "header-file", "", usageQueryHeaderFile)
	grafanaCmd.AddCommand(alertRulesCmd, dashboardsCmd, datasourcesCmd, queryDatasourceCmd)
	var tempoURL, traceQL, tempoStartStr, tempoEndStr, traceID string
	var tempoLimit int
	var tempoHeaderFlags []string
	var tempoHeaderFile string
	tempoCmd := &cobra.Command{
		Use:   "tempo",
		Short: "Search traces or fetch one trace from Tempo",
		Long: `Reads traces from an existing Grafana Tempo server: search with
TraceQL, then fetch one full trace by its ID. Read-only.`,
		Example: `# Recent traces of the checkout service
k8g query tempo search --url https://tempo:3200 --query '{resource.service.name="checkout"}'
# One full trace
k8g query tempo trace --url https://tempo:3200 --id 4bf92f3577b34da6a3ce929d0e0e4736`,
	}
	searchCmd := &cobra.Command{Use: "search", Short: "Search traces with a TraceQL query", Long: `Searches Tempo with a TraceQL query and lists the matching traces with
their IDs. The default query {} matches every trace. Without --start
and --end, Tempo's own default time window is used.`,
		Example: `# Recent traces of the checkout service
k8g query tempo search --url https://tempo:3200 --query '{resource.service.name="checkout"}'
# Slow requests between 10:00 and 11:00 UTC
k8g query tempo search --url https://tempo:3200 --query '{duration > 2s}' --start 2026-01-15T10:00:00Z --end 2026-01-15T11:00:00Z
# Any 50 recent traces
k8g query tempo search --url https://tempo:3200 --limit 50`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tempoURL == "" {
				return fail(2, "query tempo requires --url")
			}
			client, err := tempo.New(tempoURL, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			if client.Headers, err = parseHeaders(tempoHeaderFlags, tempoHeaderFile); err != nil {
				return fail(2, err.Error())
			}
			if err := credentialsOverHTTP(cmd, tempoURL, client.Headers); err != nil {
				return err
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
	searchCmd.Flags().StringVar(&tempoURL, "url", "", "Tempo base URL, e.g. https://tempo.tracing.svc:3200 (required)")
	searchCmd.Flags().StringVar(&traceQL, "query", "{}", "TraceQL expression; {} matches every trace")
	searchCmd.Flags().StringVar(&tempoStartStr, "start", "", "Start of the search window, as RFC3339 (default: Tempo's own window)")
	searchCmd.Flags().StringVar(&tempoEndStr, "end", "", "End of the search window, as RFC3339")
	searchCmd.Flags().IntVar(&tempoLimit, "limit", 20, "Most traces to return (up to 200)")
	searchCmd.Flags().StringArrayVar(&tempoHeaderFlags, "header", nil, usageQueryHeader)
	searchCmd.Flags().StringVar(&tempoHeaderFile, "header-file", "", usageQueryHeaderFile)
	traceCmd := &cobra.Command{Use: "trace", Short: "Fetch one full trace by its ID", Long: `Fetches one full trace, with all its spans, by its ID. Find IDs with
'k8g query tempo search'.`,
		Example: `# Fetch one trace
k8g query tempo trace --url https://tempo:3200 --id 4bf92f3577b34da6a3ce929d0e0e4736
# As YAML
k8g query tempo trace --url https://tempo:3200 --id 4bf92f3577b34da6a3ce929d0e0e4736 -o yaml`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tempoURL == "" || traceID == "" {
				return fail(2, "query tempo trace requires --url and --id")
			}
			client, err := tempo.New(tempoURL, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			if client.Headers, err = parseHeaders(tempoHeaderFlags, tempoHeaderFile); err != nil {
				return fail(2, err.Error())
			}
			if err := credentialsOverHTTP(cmd, tempoURL, client.Headers); err != nil {
				return err
			}
			result, err := client.TraceByID(cmd.Context(), traceID)
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
			return renderQueryResult(out, output, result)
		}}
	traceCmd.Flags().StringVar(&tempoURL, "url", "", "Tempo base URL, e.g. https://tempo.tracing.svc:3200 (required)")
	traceCmd.Flags().StringVar(&traceID, "id", "", "Trace ID in hex, from 'query tempo search' (required)")
	traceCmd.Flags().StringArrayVar(&tempoHeaderFlags, "header", nil, usageQueryHeader)
	traceCmd.Flags().StringVar(&tempoHeaderFile, "header-file", "", usageQueryHeaderFile)
	tempoCmd.AddCommand(searchCmd, traceCmd)
	var pyroscopeURL, pyroscopeQuery, pyroscopeStartStr, pyroscopeEndStr, pyroscopeHeaderFile string
	var pyroscopeLimit int
	var pyroscopeSince time.Duration
	var pyroscopeHeaderFlags []string
	pyroscopeCmd := &cobra.Command{Use: "pyroscope", Short: "Read a continuous profile over a window as its heaviest functions",
		Long: `Runs one read-only profile query against Grafana Pyroscope and prints the
functions holding the most self time, as JSON or YAML. No flame graph is
rendered or stored: a terminal can act on a ranked list, not on a picture.

Use it next to a pod.oom-killed finding, over the window in which the kill
happened: the finding carries the matching allocation query under
correlationQueries. For CPU, 'k8g rightsize' reports throttling, and a CPU
profile of the same window shows where the time went. Function names come
from the remote profile and are escaped before being shown.`,
		Example: `# What used CPU in the namespace over the last 15 minutes
k8g query pyroscope --url http://pyroscope:4040 --since 15m \
  --query 'process_cpu:cpu:nanoseconds:cpu:nanoseconds{namespace="shop"}'

# Memory of one Pod around an OOM, by explicit window
k8g query pyroscope --url http://pyroscope:4040 \
  --query 'memory:alloc_space:bytes:space:bytes{namespace="shop",pod="checkout-7d9"}' \
  --start 2026-01-15T10:00:00Z --end 2026-01-15T10:15:00Z`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if pyroscopeURL == "" || pyroscopeQuery == "" {
				return fail(2, "query pyroscope requires --url and --query")
			}
			client, err := pyroscope.New(pyroscopeURL, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			if client.Headers, err = parseHeaders(pyroscopeHeaderFlags, pyroscopeHeaderFile); err != nil {
				return fail(2, err.Error())
			}
			if err := credentialsOverHTTP(cmd, pyroscopeURL, client.Headers); err != nil {
				return err
			}
			var from, until time.Time
			switch {
			case pyroscopeStartStr != "" || pyroscopeEndStr != "":
				if pyroscopeStartStr == "" || pyroscopeEndStr == "" {
					return fail(2, "--start and --end go together (RFC3339); use --since for a window ending now")
				}
				if from, err = time.Parse(time.RFC3339, pyroscopeStartStr); err != nil {
					return fail(2, "invalid --start: "+err.Error())
				}
				if until, err = time.Parse(time.RFC3339, pyroscopeEndStr); err != nil {
					return fail(2, "invalid --end: "+err.Error())
				}
			default:
				if pyroscopeSince <= 0 || pyroscopeSince > 24*time.Hour {
					return fail(2, "--since must be between 1s and 24h, or give --start and --end")
				}
				until = time.Now().UTC()
				from = until.Add(-pyroscopeSince)
			}
			profile, err := client.Top(cmd.Context(), pyroscopeQuery, from, until, pyroscopeLimit)
			if err != nil {
				return fail(1, "query failed: "+err.Error())
			}
			return renderQueryResult(out, output, profile)
		}}
	pyroscopeCmd.Flags().StringVar(&pyroscopeURL, "url", "", "Pyroscope base URL, e.g. http://pyroscope.profiling.svc:4040 (required)")
	pyroscopeCmd.Flags().StringVar(&pyroscopeQuery, "query", "", "Pyroscope selector, e.g. 'process_cpu:cpu:nanoseconds:cpu:nanoseconds{namespace=\"shop\"}' (required)")
	pyroscopeCmd.Flags().DurationVar(&pyroscopeSince, "since", 15*time.Minute, "Window ending now; ignored when --start and --end are given")
	pyroscopeCmd.Flags().StringVar(&pyroscopeStartStr, "start", "", "Start of the window as RFC3339 (2026-01-15T10:00:00Z)")
	pyroscopeCmd.Flags().StringVar(&pyroscopeEndStr, "end", "", "End of the window as RFC3339")
	pyroscopeCmd.Flags().IntVar(&pyroscopeLimit, "limit", pyroscope.DefaultLimit, "Most functions to return (1-200)")
	pyroscopeCmd.Flags().StringArrayVar(&pyroscopeHeaderFlags, "header", nil, usageQueryHeader)
	pyroscopeCmd.Flags().StringVar(&pyroscopeHeaderFile, "header-file", "", usageQueryHeaderFile)

	root.AddCommand(promCmd, lokiCmd, grafanaCmd, tempoCmd, pyroscopeCmd)
	return root
}
