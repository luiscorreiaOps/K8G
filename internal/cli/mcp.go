package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/luiscorreiaOps/K8G/internal/tracegraph"
	"github.com/spf13/cobra"
)

// mcpOptionsFlags holds the startup settings (--model-endpoint, the probe
// endpoints, --incidents-db) shared with the API "serve" command, so both
// MCP transports offer the same optional advisor, probes and incident
// memory as the HTTP API, configured only by this process's flags.
type mcpOptionsFlags struct {
	mf                                              modelFlags
	lokiEndpoint, prometheusEndpoint, tempoEndpoint string
	elasticsearchEndpoint, elasticsearchIndex       string
	jaegerEndpoint                                  string
	headers                                         probeHeaderSet
	incidentsDB                                     string
	logLimit, traceLimit, elasticsearchLimit        int
	jaegerLimit, traceGraphLimit                    int
	maxPriorIncidentAge, concurrentIncidentWindow   time.Duration
	runbooksPath                                    string
	ef                                              embeddingFlags
	rankingEnabled                                  bool
	rankingScope                                    string
}

func (f *mcpOptionsFlags) register(cmd *cobra.Command) {
	f.mf.register(cmd, usageAdvisorEndpoint, usageAdvisorModel)
	cmd.Flags().StringVar(&f.lokiEndpoint, "loki-endpoint", "", usageLokiEndpoint)
	cmd.Flags().IntVar(&f.logLimit, "log-limit", 50, usageLogLimit)
	cmd.Flags().StringVar(&f.prometheusEndpoint, "prometheus-endpoint", "", usagePrometheusEndpoint)
	cmd.Flags().StringVar(&f.tempoEndpoint, "tempo-endpoint", "", usageTempoEndpoint)
	cmd.Flags().IntVar(&f.traceLimit, "trace-limit", 20, usageTraceLimit)
	cmd.Flags().StringVar(&f.elasticsearchEndpoint, "elasticsearch-endpoint", "", usageElasticsearchEndpoint)
	cmd.Flags().StringVar(&f.elasticsearchIndex, "elasticsearch-index", "", usageElasticsearchIndex)
	cmd.Flags().IntVar(&f.elasticsearchLimit, "elasticsearch-limit", 50, usageElasticsearchLimit)
	cmd.Flags().StringVar(&f.jaegerEndpoint, "jaeger-endpoint", "", usageJaegerEndpoint)
	cmd.Flags().IntVar(&f.jaegerLimit, "jaeger-limit", 20, usageJaegerLimit)
	f.headers.register(cmd.Flags(), "loki", "prometheus", "tempo", "elasticsearch", "jaeger")
	cmd.Flags().IntVar(&f.traceGraphLimit, "trace-graph-limit", tracegraph.DefaultMaxTracesPerInvestigation, usageTraceGraphLimit)
	cmd.Flags().StringVar(&f.incidentsDB, "incidents-db", "", "Incidents database for history, the incident graph, runbooks and ranking; only read")
	cmd.Flags().DurationVar(&f.maxPriorIncidentAge, "max-prior-incident-age", 24*time.Hour, usageMaxPriorIncidentAge)
	cmd.Flags().DurationVar(&f.concurrentIncidentWindow, "concurrent-incident-window", time.Hour, usageConcurrentIncidentWindow)
	cmd.Flags().StringVar(&f.runbooksPath, "runbooks-path", "", "Runbook folder indexed by 'k8g docs index'; enables search_runbooks (requires --incidents-db); must not be writable by others")
	// The embedding flags share the model flags' profiles file and egress
	// guard, exactly as in 'investigate'.
	f.ef.setup = f.mf.setup
	f.ef.register(cmd, "hybrid search for search_runbooks; requires --runbooks-path")
	cmd.Flags().BoolVar(&f.rankingEnabled, "ranking", false, "Score and order incidents with the learned ranking model in --incidents-db; never hides items")
	cmd.Flags().StringVar(&f.rankingScope, "ranking-scope", ranking.ScopeWithinSeverity, "With --ranking: within-severity (reorder inside each severity) or global")
}

// build resolves the flags into mcp.Options, mirroring the API "serve"
// command's construction.
func (f *mcpOptionsFlags) build(ctx context.Context, log *logx.Logger, base mcp.Options) (mcp.Options, func(), error) {
	noop := func() {}
	if err := f.validateAI(); err != nil {
		return base, noop, err
	}
	advisor, err := f.mf.build()
	if err != nil {
		return base, noop, err
	}
	base.Advisor = advisor
	base.LogLimit, base.TraceLimit = f.logLimit, f.traceLimit
	base.TraceGraphLimit = f.traceGraphLimit
	base.MaxPriorIncidentAge, base.ConcurrentIncidentWindow = f.maxPriorIncidentAge, f.concurrentIncidentWindow
	headers, err := f.headers.resolve(log, probeEndpoints{loki: f.lokiEndpoint, prometheus: f.prometheusEndpoint, tempo: f.tempoEndpoint, elasticsearch: f.elasticsearchEndpoint, jaeger: f.jaegerEndpoint})
	if err != nil {
		return base, noop, err
	}
	if f.lokiEndpoint != "" {
		client, err := loki.New(f.lokiEndpoint, 15*time.Second)
		if err != nil {
			return base, noop, err
		}
		client.Headers = headers.loki
		base.LokiClient = client
	}
	if f.prometheusEndpoint != "" {
		client, err := prometheus.New(f.prometheusEndpoint, 15*time.Second)
		if err != nil {
			return base, noop, err
		}
		client.Headers = headers.prometheus
		base.PrometheusClient = client
	}
	if f.tempoEndpoint != "" {
		client, err := tempo.New(f.tempoEndpoint, 15*time.Second)
		if err != nil {
			return base, noop, err
		}
		client.Headers = headers.tempo
		base.TempoClient = client
	}
	if f.elasticsearchEndpoint != "" {
		if f.elasticsearchIndex == "" {
			return base, noop, fmt.Errorf("--elasticsearch-endpoint requires --elasticsearch-index")
		}
		client, err := elasticsearch.New(f.elasticsearchEndpoint, f.elasticsearchIndex, 15*time.Second)
		if err != nil {
			return base, noop, err
		}
		client.Headers = headers.elasticsearch
		base.ElasticsearchClient = client
		base.ElasticsearchLimit = f.elasticsearchLimit
	}
	if f.jaegerEndpoint != "" {
		client, err := jaeger.New(f.jaegerEndpoint, 15*time.Second)
		if err != nil {
			return base, noop, err
		}
		client.Headers = headers.jaeger
		base.JaegerClient = client
		base.JaegerLimit = f.jaegerLimit
	}
	closeStore := noop
	if f.incidentsDB != "" {
		store, err := incidentstore.Open(f.incidentsDB)
		if err != nil {
			return base, noop, fmt.Errorf("cannot open incidents database: %w", err)
		}
		base.IncidentStore = store
		closeStore = func() { _ = store.Close() }
		if f.rankingEnabled {
			if err := applyScoringRankingKey(ctx, store); err != nil {
				closeStore()
				return base, noop, err
			}
		}
	}
	base.Ranking, base.RankingScope = f.rankingEnabled, f.rankingScope
	if f.runbooksPath != "" {
		collectionID, err := runbookdocs.CollectionID(f.runbooksPath)
		if err != nil {
			closeStore()
			return base, noop, fmt.Errorf("invalid --runbooks-path: %w", err)
		}
		embedder, err := f.ef.build(queryEmbeddingTimeout)
		if err != nil {
			closeStore()
			return base, noop, err
		}
		base.RunbookSearch = newRunbookToolSearcher(base.IncidentStore, collectionID, sourceFrom(embedder)).search
	}
	return base, func() { closeStore(); f.mf.setup.close() }, nil
}

// validateAI checks the search_runbooks and ranking flags before anything
// is opened.
func (f *mcpOptionsFlags) validateAI() error {
	if !ranking.ValidScope(f.rankingScope) {
		return fmt.Errorf("--ranking-scope must be within-severity or global")
	}
	if !f.rankingEnabled && f.rankingScope != ranking.ScopeWithinSeverity {
		return fmt.Errorf("--ranking-scope requires --ranking")
	}
	if f.rankingEnabled && f.incidentsDB == "" {
		return fmt.Errorf("--ranking requires --incidents-db (the active model and incident history live there)")
	}
	if f.runbooksPath != "" && f.incidentsDB == "" {
		return fmt.Errorf("--runbooks-path requires --incidents-db (where 'k8g docs index' stored the collection)")
	}
	ef := &f.ef
	if f.runbooksPath == "" && (ef.configured() || ef.allowNonLoopback || len(ef.allowedHosts) > 0 || ef.tlsTrustFile != "" || ef.conn.set()) {
		return fmt.Errorf("--embedding-* options require --runbooks-path")
	}
	return nil
}

func mcpCommand(cfg *config.Config, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	optFlags := &mcpOptionsFlags{}
	root := &cobra.Command{Use: "mcp", Short: "Serve read-only MCP tools (scan, incidents, investigate, plan, query_incident_graph, search_runbooks, describe_rule) over stdio; no execution/approval tool exists",
		Long: `Let an AI assistant use K8G as a set of read-only tools through the Model
Context Protocol (MCP). 'k8g mcp' talks MCP over standard input and output,
so the assistant (Claude Desktop, an IDE agent or any MCP client) starts it
as a local process. To serve the same tools over HTTP instead, use
'k8g mcp serve-http'.

Tools: scan, incidents, investigate, plan, query_incident_graph,
search_runbooks and describe_rule. None of them changes the cluster: no
tool applies, approves or executes anything, and plan only drafts.
The query_incident_graph tool needs --incidents-db, search_runbooks needs
both --runbooks-path and --incidents-db, and the flag --ranking orders the
incidents tool's output with the learned model stored in --incidents-db.

Everything a tool may reach is fixed by these flags at startup: the
observability endpoints, the model, the database and the runbook folder. A
tool call can never pick its own endpoint, path or database. The cluster
scope comes from the global -n/-A flags. For hybrid runbook search, pass
the same --embedding-model the runbooks were indexed with.

A typical client entry:

  {"mcpServers": {"k8g": {"command": "k8g", "args": ["mcp", "-n", "shop"]}}}

See docs/ai/rag.md and docs/ai/ranking.md.`,
		Example: `# Start the MCP server for one namespace (MCP clients run this for you)
k8g mcp -n shop

# Give the investigate tool metrics and logs
k8g mcp -n shop --prometheus-endpoint http://127.0.0.1:9090 \
  --loki-endpoint http://127.0.0.1:3100

# Enable incident history and runbook search
k8g mcp -A --incidents-db ~/k8g/incidents.db --runbooks-path ~/runbooks

# Serve the same tools over HTTP instead of stdio
k8g mcp serve-http --token-file ~/.config/k8g-tokens/api.token -n shop`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			timeout, _ := time.ParseDuration(cfg.Timeout)
			opts, closeStore, err := optFlags.build(cmd.Context(), logFor(cmd, "mcp"), mcp.Options{Version: Version, Timeout: timeout, Collect: collect})
			if err != nil {
				return fail(2, err.Error())
			}
			defer closeStore()
			var in io.Reader = cmd.InOrStdin()
			if err := mcp.Serve(cmd.Context(), in, cmd.OutOrStdout(), opts); err != nil {
				return fail(1, err.Error())
			}
			return nil
		}}
	optFlags.register(root)
	var credential, address string
	var oidcOpts oidcFlags
	// serve-http has its own flag set: the model setup registers its
	// shared flags (--model-config, egress) on one command only.
	httpFlags := &mcpOptionsFlags{}
	serveHTTP := &cobra.Command{Use: "serve-http", Short: "Serve the MCP tools over authenticated HTTP on loopback",
		Long: `Offer the same read-only tools as 'k8g mcp' over HTTP (MCP Streamable
HTTP, JSON-RPC at /mcp), for clients that cannot start a local process.

Every request must send "Authorization: Bearer <token>", using the token
file made by 'k8g api-token'; with --oidc-issuer-url it also accepts OIDC
identities. The endpoint listens on loopback only.

Sessions live in memory (at most 1024, closed after 30 idle minutes), so a
restart ends them and clients connect again. All other flags work as in
'k8g mcp'.`,
		Example: `# Create a token and serve the tools over HTTP for one namespace
k8g api-token --file ~/.config/k8g-tokens/mcp.token
k8g mcp serve-http --token-file ~/.config/k8g-tokens/mcp.token -n shop

# Listen on another loopback port and accept OIDC identities too
k8g mcp serve-http --token-file ~/.config/k8g-tokens/mcp.token \
  --listen 127.0.0.1:9098 \
  --oidc-issuer-url https://sso.example.com --oidc-audience k8g`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "serve-http requires explicit --token-file")
			}
			token, err := localapi.LoadToken(credential)
			if err != nil {
				return fail(2, err.Error())
			}
			timeout, _ := time.ParseDuration(cfg.Timeout)
			opts, closeStore, err := httpFlags.build(cmd.Context(), logFor(cmd, "mcp-http"), mcp.Options{Version: Version, Timeout: timeout, Collect: collect})
			if err != nil {
				return fail(2, err.Error())
			}
			defer closeStore()
			httpOpts := mcp.HTTPOptions{Options: opts, Token: token}
			oidcReviewer, err := oidcOpts.reviewer(logFor(cmd, "oidc"))
			if err != nil {
				return fail(2, err.Error())
			}
			if oidcReviewer != nil {
				httpOpts.TokenReviewer = oidcReviewer
			}
			log := logFor(cmd, "mcp-http")
			httpOpts.Logger = log
			handler, err := mcp.NewHTTP(httpOpts)
			if err != nil {
				return fail(2, err.Error())
			}
			return runLogged(cmd, log, "mcp serve-http", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", false, oidcOpts.issuerURL))}, func() error {
				if err := mcp.ServeHTTPTransport(cmd.Context(), address, handler, false, func(a string) { log.Infof("Authenticated MCP HTTP endpoint listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serveHTTP.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g api-token' (required)")
	serveHTTP.Flags().StringVar(&address, "listen", "127.0.0.1:8098", "Loopback IP and port to listen on; other addresses are refused")
	serveHTTP.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", usageOIDCIssuer)
	serveHTTP.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", usageOIDCAudience)
	httpFlags.register(serveHTTP)
	root.AddCommand(serveHTTP)
	return root
}
