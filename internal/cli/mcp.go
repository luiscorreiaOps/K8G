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
	f.mf.register(cmd, "Explicit loopback model origin, e.g. http://127.0.0.1:8088 -- an operator-time setting (never caller-supplied per call); enables the local advisor for the investigate tool, same fallback behavior as 'k8g investigate --llm choice'", "Model identifier served by --model-endpoint")
	cmd.Flags().StringVar(&f.lokiEndpoint, "loki-endpoint", "", "Loki base URL -- an operator-time setting (never caller-supplied per call); enables the real concurrent logs probe for the investigate tool's adaptive mode")
	cmd.Flags().IntVar(&f.logLimit, "log-limit", 50, "Maximum log lines to request from --loki-endpoint")
	cmd.Flags().StringVar(&f.prometheusEndpoint, "prometheus-endpoint", "", "Prometheus base URL -- an operator-time setting (never caller-supplied per call); enables the real concurrent metrics probe for the investigate tool's adaptive mode")
	cmd.Flags().StringVar(&f.tempoEndpoint, "tempo-endpoint", "", "Tempo base URL -- an operator-time setting (never caller-supplied per call); enables the real concurrent traces probe for the investigate tool's adaptive mode")
	cmd.Flags().IntVar(&f.traceLimit, "trace-limit", 20, "Maximum traces to request from --tempo-endpoint")
	cmd.Flags().StringVar(&f.elasticsearchEndpoint, "elasticsearch-endpoint", "", "Elasticsearch base URL -- an operator-time setting (never caller-supplied per call); enables a second, independent real concurrent logs probe for the investigate tool's adaptive mode")
	cmd.Flags().StringVar(&f.elasticsearchIndex, "elasticsearch-index", "", "Elasticsearch index (or pattern/alias) to search; required with --elasticsearch-endpoint")
	cmd.Flags().IntVar(&f.elasticsearchLimit, "elasticsearch-limit", 50, "Maximum hits to request from --elasticsearch-endpoint")
	cmd.Flags().StringVar(&f.jaegerEndpoint, "jaeger-endpoint", "", "Jaeger query service base URL -- an operator-time setting (never caller-supplied per call); enables a second, independent real concurrent traces probe for the investigate tool's adaptive mode")
	cmd.Flags().IntVar(&f.jaegerLimit, "jaeger-limit", 20, "Maximum traces to request from --jaeger-endpoint")
	f.headers.register(cmd.Flags(), "loki", "prometheus", "tempo", "elasticsearch", "jaeger")
	cmd.Flags().IntVar(&f.traceGraphLimit, "trace-graph-limit", tracegraph.DefaultMaxTracesPerInvestigation, "(--tempo-endpoint/--jaeger-endpoint only) Maximum full traces to fetch by ID, AFTER the investigation itself already returned, to derive caller->callee edges from their own parent/child span structure (C5) -- bounded separately from --trace-limit/--jaeger-limit since each is one extra sequential call")
	cmd.Flags().StringVar(&f.incidentsDB, "incidents-db", "", "Optional SQLite file: look up prior knowledge of a past Incident with this exact same fingerprint and OTHER concurrent incidents for the investigate tool's adaptive mode; held open for this process's entire lifetime, read-only, never written to")
	cmd.Flags().DurationVar(&f.maxPriorIncidentAge, "max-prior-incident-age", 24*time.Hour, "A looked-up prior Incident older than this is still reported but marked stale")
	cmd.Flags().DurationVar(&f.concurrentIncidentWindow, "concurrent-incident-window", time.Hour, "Look back this far (or further, to cover the target's own prior Incident window if longer) for OTHER incidents in the same cluster/namespace with no ownership relation to this one")
	cmd.Flags().StringVar(&f.runbooksPath, "runbooks-path", "", "Local Markdown collection indexed into --incidents-db by 'k8g docs index' -- an operator-time setting (never caller-supplied per call); enables the search_runbooks tool; requires --incidents-db")
	// The embedding flags share the model flags' profiles file and egress
	// guard, exactly as in 'investigate'.
	f.ef.setup = f.mf.setup
	f.ef.register(cmd, "optional: hybrid retrieval for the search_runbooks tool; needs a collection indexed with the same --embedding-model; requires --runbooks-path")
	cmd.Flags().BoolVar(&f.rankingEnabled, "ranking", false, "Attach a learned priority (score, model version, top feature contributions) to the incidents tool's findings and incidents and order by it within --ranking-scope, using the active model in --incidents-db; read-only (no snapshot, label or model is written), never changes severity or hides an item (see docs/ai/ranking.md)")
	cmd.Flags().StringVar(&f.rankingScope, "ranking-scope", ranking.ScopeWithinSeverity, "With --ranking: within-severity reorders only among equal severities; global orders by score alone")
}

// build resolves the flags into mcp.Options, mirroring the API "serve"
// command's construction.
func (f *mcpOptionsFlags) build(log *logx.Logger, base mcp.Options) (mcp.Options, func(), error) {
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
	root := &cobra.Command{Use: "mcp", Short: "Serve read-only MCP tools (scan, incidents, investigate, plan, query_incident_graph, search_runbooks, describe_rule) over stdio; no execution/approval tool exists", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		opts, closeStore, err := optFlags.build(logFor(cmd, "mcp"), mcp.Options{Version: Version, Timeout: timeout, Collect: collect})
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
	serveHTTP := &cobra.Command{Use: "serve-http", Short: "Serve the same read-only MCP tools as an authenticated HTTP JSON-RPC endpoint on loopback instead of stdio", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "serve-http requires explicit --token-file")
		}
		token, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		timeout, _ := time.ParseDuration(cfg.Timeout)
		opts, closeStore, err := httpFlags.build(logFor(cmd, "mcp-http"), mcp.Options{Version: Version, Timeout: timeout, Collect: collect})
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
	serveHTTP.Flags().StringVar(&credential, "token-file", "", "Private API token file (same format as 'k8g api-token')")
	serveHTTP.Flags().StringVar(&address, "listen", "127.0.0.1:8098", "Literal loopback IP and port")
	serveHTTP.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", "Also accept any bearer token that is a valid OIDC identity token from this issuer (enables real OIDC verification alongside --token-file)")
	serveHTTP.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", "Required token audience when --oidc-issuer-url is set")
	httpFlags.register(serveHTTP)
	root.AddCommand(serveHTTP)
	return root
}
