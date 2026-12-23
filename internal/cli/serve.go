package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/k8sauth"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/oidc"
	"github.com/luiscorreiaOps/K8G/internal/tracegraph"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func apiCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "api-token", Short: "Create a new private local API token file without printing the token", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tokenPath == "" {
			return fail(2, "api-token requires --file")
		}
		if err := localapi.GenerateToken(tokenPath); err != nil {
			return fail(1, "cannot create token file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private API token file %q\n", tokenPath)
		return err
	}}
	token.Flags().StringVar(&tokenPath, "file", "", "New token JSON file (0600), never overwritten")
	var credential, address string
	var serviceAccountAuth bool
	var oidcOpts oidcFlags
	var lokiEndpoint, prometheusEndpoint, tempoEndpoint, incidentsDB string
	var elasticsearchEndpoint, elasticsearchIndex string
	var jaegerEndpoint string
	var headerFlags probeHeaderSet
	var logLimit, traceLimit, elasticsearchLimit, jaegerLimit, traceGraphLimit int
	var maxPriorIncidentAge, concurrentIncidentWindow time.Duration
	mf := &modelFlags{}
	serve := &cobra.Command{Use: "serve", Short: "Serve authenticated read-only diagnostics on loopback; execution is unavailable", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "serve requires explicit --token-file")
		}
		token, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		timeout, _ := time.ParseDuration(cfg.Timeout)
		opts := localapi.Options{Token: token, Timeout: timeout, Version: Version, Collect: collect, LogLimit: logLimit, TraceLimit: traceLimit, TraceGraphLimit: traceGraphLimit, MaxPriorIncidentAge: maxPriorIncidentAge, ConcurrentIncidentWindow: concurrentIncidentWindow}
		// The advisor is built once for the process, so Guarded cache,
		// circuit-breaker and concurrency state (and Router latency
		// tracking) are shared across all POST /v1/investigate requests.
		advisor, err := mf.build()
		if err != nil {
			return fail(2, err.Error())
		}
		defer mf.setup.close()
		opts.Advisor = advisor
		headers, err := headerFlags.resolve(logFor(cmd, "local-api"), probeEndpoints{loki: lokiEndpoint, prometheus: prometheusEndpoint, tempo: tempoEndpoint, elasticsearch: elasticsearchEndpoint, jaeger: jaegerEndpoint})
		if err != nil {
			return fail(2, err.Error())
		}
		if lokiEndpoint != "" {
			client, err := loki.New(lokiEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers.loki
			opts.LokiClient = client
		}
		if prometheusEndpoint != "" {
			client, err := prometheus.New(prometheusEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers.prometheus
			opts.PrometheusClient = client
		}
		if tempoEndpoint != "" {
			client, err := tempo.New(tempoEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers.tempo
			opts.TempoClient = client
		}
		if elasticsearchEndpoint != "" {
			if elasticsearchIndex == "" {
				return fail(2, "--elasticsearch-endpoint requires --elasticsearch-index")
			}
			client, err := elasticsearch.New(elasticsearchEndpoint, elasticsearchIndex, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers.elasticsearch
			opts.ElasticsearchClient = client
			opts.ElasticsearchLimit = elasticsearchLimit
		}
		if jaegerEndpoint != "" {
			client, err := jaeger.New(jaegerEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			client.Headers = headers.jaeger
			opts.JaegerClient = client
			opts.JaegerLimit = jaegerLimit
		}
		if incidentsDB != "" {
			store, err := incidentstore.Open(incidentsDB)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			opts.IncidentStore = store
		}
		var reviewers []func(context.Context, string) (string, error)
		if serviceAccountAuth {
			restCfg, namespace, err := connectForAuth()
			if err != nil {
				return fail(1, "cannot connect for --serviceaccount-auth: "+err.Error())
			}
			clientset, err := kubernetes.NewForConfig(restCfg)
			if err != nil {
				return fail(1, "cannot build Kubernetes client for --serviceaccount-auth: "+err.Error())
			}
			verifier, err := k8sauth.New(clientset, namespace)
			if err != nil {
				return fail(2, err.Error())
			}
			reviewers = append(reviewers, verifier.Verify)
		}
		oidcReviewer, err := oidcOpts.reviewer(logFor(cmd, "oidc"))
		if err != nil {
			return fail(2, err.Error())
		}
		if oidcReviewer != nil {
			reviewers = append(reviewers, oidcReviewer)
		}
		if len(reviewers) > 0 {
			opts.TokenReviewer = oidc.Chain(reviewers...)
		}
		log := logFor(cmd, "local-api")
		opts.Logger = log
		handler, err := localapi.New(opts)
		if err != nil {
			return fail(2, err.Error())
		}
		return runLogged(cmd, log, "serve (read-only REST API)", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", serviceAccountAuth, oidcOpts.issuerURL)), logx.F("incidents db", orOff(incidentsDB)), logx.F("model", mf.describe()), logx.F("probes", probeSummary(lokiEndpoint, prometheusEndpoint, tempoEndpoint, elasticsearchEndpoint, jaegerEndpoint))}, func() error {
			if err := localapi.Serve(cmd.Context(), address, handler, func(a string) { log.Infof("Authenticated read-only API listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&credential, "token-file", "", "Private API token file")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8099", "Literal loopback IP and port")
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, "Also accept any bearer token that is both a real, currently-valid Kubernetes identity (TokenReview) AND independently authorized to read Pods in this process's own namespace (SubjectAccessReview) -- e.g. a caller's own projected ServiceAccount token, instead of only this process's static --token-file secret. Requires this process's own ServiceAccount be granted create on tokenreviews.authentication.k8s.io and subjectaccessreviews.authorization.k8s.io (cluster-scoped; opt-in, not granted by default)")
	mf.register(serve, "Explicit loopback model origin, e.g. http://127.0.0.1:8088 -- an operator-time setting (never caller-supplied per request); enables the local advisor for POST /v1/investigate, same fallback behavior as 'k8g investigate --llm choice'", "Model identifier served by --model-endpoint")
	serve.Flags().StringVar(&lokiEndpoint, "loki-endpoint", "", "Loki base URL -- an operator-time setting (never caller-supplied per request); enables the real concurrent logs probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --loki-endpoint'")
	serve.Flags().IntVar(&logLimit, "log-limit", 50, "Maximum log lines to request from --loki-endpoint")
	serve.Flags().StringVar(&prometheusEndpoint, "prometheus-endpoint", "", "Prometheus base URL -- an operator-time setting (never caller-supplied per request); enables the real concurrent metrics probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --prometheus-endpoint'")
	serve.Flags().StringVar(&tempoEndpoint, "tempo-endpoint", "", "Tempo base URL -- an operator-time setting (never caller-supplied per request); enables the real concurrent traces probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --tempo-endpoint'")
	serve.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", "Also accept any bearer token that is a valid OIDC identity token from this issuer (enables real OIDC verification alongside --token-file/--serviceaccount-auth)")
	serve.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", "Required token audience when --oidc-issuer-url is set")
	serve.Flags().IntVar(&traceLimit, "trace-limit", 20, "Maximum traces to request from --tempo-endpoint")
	serve.Flags().StringVar(&elasticsearchEndpoint, "elasticsearch-endpoint", "", "Elasticsearch base URL -- an operator-time setting (never caller-supplied per request); enables a second, independent real concurrent logs probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --elasticsearch-endpoint'")
	serve.Flags().StringVar(&elasticsearchIndex, "elasticsearch-index", "", "Elasticsearch index (or pattern/alias) to search; required with --elasticsearch-endpoint")
	serve.Flags().IntVar(&elasticsearchLimit, "elasticsearch-limit", 50, "Maximum hits to request from --elasticsearch-endpoint")
	serve.Flags().StringVar(&jaegerEndpoint, "jaeger-endpoint", "", "Jaeger query service base URL -- an operator-time setting (never caller-supplied per request); enables a second, independent real concurrent traces probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --jaeger-endpoint'")
	serve.Flags().IntVar(&jaegerLimit, "jaeger-limit", 20, "Maximum traces to request from --jaeger-endpoint")
	headerFlags.register(serve.Flags(), "loki", "prometheus", "tempo", "elasticsearch", "jaeger")
	serve.Flags().IntVar(&traceGraphLimit, "trace-graph-limit", tracegraph.DefaultMaxTracesPerInvestigation, "(--tempo-endpoint/--jaeger-endpoint only) Maximum full traces to fetch by ID, AFTER the investigation itself already returned, to derive caller->callee edges from their own parent/child span structure (C5) -- bounded separately from --trace-limit/--jaeger-limit since each is one extra sequential call")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", "Optional SQLite file: look up prior knowledge of a past Incident with this exact same fingerprint and OTHER concurrent incidents for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --db'; held open for this process's entire lifetime, read-only, never written to by this API")
	serve.Flags().DurationVar(&maxPriorIncidentAge, "max-prior-incident-age", 24*time.Hour, "A looked-up prior Incident older than this is still reported but marked stale")
	serve.Flags().DurationVar(&concurrentIncidentWindow, "concurrent-incident-window", time.Hour, "Look back this far (or further, to cover the target's own prior Incident window if longer) for OTHER incidents in the same cluster/namespace with no ownership relation to this one")
	var healthToken, healthAddress string
	health := &cobra.Command{Use: "api-health", Short: "Check the authenticated loopback API without printing credentials", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if healthToken == "" {
			return fail(2, "api-health requires --token-file")
		}
		token, err := localapi.LoadToken(healthToken)
		if err != nil {
			return fail(2, err.Error())
		}
		if err = localapi.Health(cmd.Context(), healthAddress, token); err != nil {
			return fail(3, "API health check failed")
		}
		return nil
	}}
	health.Flags().StringVar(&healthToken, "token-file", "", "Private API token file")
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8099", "Literal loopback API address")
	return []*cobra.Command{token, serve, health}
}
