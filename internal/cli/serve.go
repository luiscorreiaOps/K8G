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

// Flag descriptions shared by the server commands (serve, mcp serve-http,
// a2a-serve, metrics-serve and the webhook receivers).
const (
	usageServiceAccountAuth = "Also accept Kubernetes tokens that may get Pods here; needs TokenReview/SubjectAccessReview RBAC"
	usageOIDCIssuer         = "Also accept OIDC ID tokens from this https issuer; requires --oidc-audience"
	usageOIDCAudience       = "Audience the OIDC tokens must carry; required with --oidc-issuer-url"
	usageTLSCert            = "Serve HTTPS with this PEM certificate; requires --tls-key-file"
	usageTLSKey             = "PEM private key for --tls-cert-file"
	usageTLSClientCA        = "Require client certificates signed by this PEM CA (mutual TLS); requires --tls-cert-file"
	usageHealthTLSTrust     = "PEM CA to trust when the server uses --tls-cert-file; requires --tls-server-name"
	usageHealthTLSName      = "DNS name in the server's TLS certificate; required with --tls-trust-file"
	usageListenOrNonLoop    = "IP and port to listen on; loopback only unless --allow-nonloopback-bind"
	usageNewAccessFile      = "Path of the new token file (required); must not exist, created 0600"
	usageReceiverDB         = "Incidents database to save incidents into (required); created if missing"

	usageAdvisorEndpoint          = "Model server for the investigation advisor, e.g. http://127.0.0.1:8088, or a provider base URL"
	usageAdvisorModel             = "Model name served by --model-endpoint or the provider"
	usageLokiEndpoint             = "Loki URL to read logs from in adaptive investigations, e.g. http://127.0.0.1:3100"
	usageLogLimit                 = "Maximum log lines read from Loki per investigation"
	usagePrometheusEndpoint       = "Prometheus URL to read metrics from in adaptive investigations, e.g. http://127.0.0.1:9090"
	usageTempoEndpoint            = "Tempo URL to read traces from in adaptive investigations"
	usageTraceLimit               = "Maximum traces read from Tempo per investigation"
	usageElasticsearchEndpoint    = "Elasticsearch URL to read logs from in adaptive investigations; requires --elasticsearch-index"
	usageElasticsearchIndex       = "Index, pattern or alias to search; required with --elasticsearch-endpoint"
	usageElasticsearchLimit       = "Maximum log hits read from Elasticsearch per investigation"
	usageJaegerEndpoint           = "Jaeger query URL to read traces from in adaptive investigations"
	usageJaegerLimit              = "Maximum traces read from Jaeger per investigation"
	usageTraceGraphLimit          = "Maximum extra traces fetched to map calls between services (Tempo or Jaeger)"
	usageIncidentsDBLookup        = "Incidents database to look up past and concurrent incidents in; records are only read"
	usageMaxPriorIncidentAge      = "Report a matching past incident older than this as stale"
	usageConcurrentIncidentWindow = "How far back to look for other, unrelated incidents in the same namespace"
)

func apiCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "api-token", Short: "Create a new private local API token file without printing the token",
		Long: `Create the token that protects 'k8g serve'. A new random token is written
to a JSON file only you can read (mode 0600); the token itself is never
printed.

Pass the file to 'k8g serve' and 'k8g api-health' with --token-file.
Clients send the hex value of its "token" field in an
"Authorization: Bearer <token>" header.

An existing file is never overwritten, so to rotate the token create a new
file and restart serve with it. The parent directory must already exist.`,
		Example: `# Create the token file for the local API
k8g api-token --file ~/.config/k8g-tokens/api.token

# Rotate: create a new file, then restart 'k8g serve' with it
k8g api-token --file ~/.config/k8g-tokens/api-new.token`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tokenPath == "" {
				return fail(2, "api-token requires --file")
			}
			if err := localapi.GenerateToken(tokenPath); err != nil {
				return fail(1, "cannot create token file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private API token file %q\n", tokenPath)
			return err
		}}
	token.Flags().StringVar(&tokenPath, "file", "", usageNewAccessFile)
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
	serve := &cobra.Command{Use: "serve", Short: "Serve authenticated read-only diagnostics on loopback; execution is unavailable",
		Long: `Run a small REST API on this machine that answers what the CLI answers:
scan results, incidents, an investigation of one workload and a drafted
remediation plan. Every endpoint is read-only; nothing can apply, approve
or execute a change through it.

Endpoints: GET /healthz, /v1/capabilities, /v1/scan and /v1/incidents;
POST /v1/investigate and /v1/plan. docs/openapi.json describes requests
and responses.

Create a token first with 'k8g api-token'; every request must send it as
"Authorization: Bearer <token>". Check a running server with
'k8g api-health'.

Two optional identities can replace the static token. With the
flag --serviceaccount-auth, a caller may send its own Kubernetes token if
it is allowed to get Pods in the served namespace; K8G's ServiceAccount then
needs create on tokenreviews and subjectaccessreviews, which is not
granted by default. With --oidc-issuer-url and --oidc-audience, an OIDC
ID token from that issuer is accepted.

The API listens on loopback only, and the cluster scope comes from the
global -n/-A flags. The observability endpoints, the model and the
incidents database are fixed here at startup and used by POST
/v1/investigate when a request sets "adaptive": true; a request can never
pick its own endpoint, file or database. Without them, investigations use
cluster evidence only, and without a model the advisor falls back to
runbook order.`,
		Example: `# Create a token, then serve the API for one namespace
k8g api-token --file ~/.config/k8g-tokens/api.token
k8g serve --token-file ~/.config/k8g-tokens/api.token -n shop

# Check from another terminal that it answers
k8g api-health --token-file ~/.config/k8g-tokens/api.token

# Add metrics and logs to adaptive investigations
k8g serve --token-file ~/.config/k8g-tokens/api.token -n shop \
  --prometheus-endpoint http://127.0.0.1:9090 \
  --loki-endpoint http://127.0.0.1:3100

# Look up past incidents from a database that 'k8g watch --db' fills
k8g serve --token-file ~/.config/k8g-tokens/api.token -A \
  --incidents-db ~/k8g/incidents.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	serve.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g api-token' (required)")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8099", "Loopback IP and port to listen on; other addresses are refused")
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, usageServiceAccountAuth)
	serve.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", usageOIDCIssuer)
	serve.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", usageOIDCAudience)
	mf.register(serve, usageAdvisorEndpoint, usageAdvisorModel)
	serve.Flags().StringVar(&lokiEndpoint, "loki-endpoint", "", usageLokiEndpoint)
	serve.Flags().IntVar(&logLimit, "log-limit", 50, usageLogLimit)
	serve.Flags().StringVar(&prometheusEndpoint, "prometheus-endpoint", "", usagePrometheusEndpoint)
	serve.Flags().StringVar(&tempoEndpoint, "tempo-endpoint", "", usageTempoEndpoint)
	serve.Flags().IntVar(&traceLimit, "trace-limit", 20, usageTraceLimit)
	serve.Flags().StringVar(&elasticsearchEndpoint, "elasticsearch-endpoint", "", usageElasticsearchEndpoint)
	serve.Flags().StringVar(&elasticsearchIndex, "elasticsearch-index", "", usageElasticsearchIndex)
	serve.Flags().IntVar(&elasticsearchLimit, "elasticsearch-limit", 50, usageElasticsearchLimit)
	serve.Flags().StringVar(&jaegerEndpoint, "jaeger-endpoint", "", usageJaegerEndpoint)
	serve.Flags().IntVar(&jaegerLimit, "jaeger-limit", 20, usageJaegerLimit)
	headerFlags.register(serve.Flags(), "loki", "prometheus", "tempo", "elasticsearch", "jaeger")
	serve.Flags().IntVar(&traceGraphLimit, "trace-graph-limit", tracegraph.DefaultMaxTracesPerInvestigation, usageTraceGraphLimit)
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", usageIncidentsDBLookup)
	serve.Flags().DurationVar(&maxPriorIncidentAge, "max-prior-incident-age", 24*time.Hour, usageMaxPriorIncidentAge)
	serve.Flags().DurationVar(&concurrentIncidentWindow, "concurrent-incident-window", time.Hour, usageConcurrentIncidentWindow)
	var healthToken, healthAddress string
	health := &cobra.Command{Use: "api-health", Short: "Check the authenticated loopback API without printing credentials",
		Long: `Check that a running 'k8g serve' answers: call GET /healthz with the
token from --token-file and exit 0 if the API accepts it.

Nothing is printed on success, and the token is never printed. Exit code 3
means the API did not answer or refused the token. Use it in scripts,
readiness checks or right after starting serve. The address must be
loopback.`,
		Example: `# Check the API on its default address
k8g api-health --token-file ~/.config/k8g-tokens/api.token

# Check an API started with --listen 127.0.0.1:9099
k8g api-health --token-file ~/.config/k8g-tokens/api.token \
  --address 127.0.0.1:9099

# Use it in a script
k8g api-health --token-file ~/.config/k8g-tokens/api.token && echo "API is up"`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if healthToken == "" {
				return fail(2, "api-health requires --token-file")
			}
			token, err := localapi.LoadToken(healthToken)
			if err != nil {
				return fail(2, err.Error())
			}
			if err = localapi.Health(cmd.Context(), healthAddress, token); err != nil {
				return fail(3, "API health check failed: "+healthCause(err))
			}
			return nil
		}}
	health.Flags().StringVar(&healthToken, "token-file", "", "Token file the server was started with (required)")
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8099", "Loopback IP and port of the running 'k8g serve'")
	return []*cobra.Command{token, serve, health}
}
