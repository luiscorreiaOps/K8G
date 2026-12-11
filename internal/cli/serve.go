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
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/oidc"
	"github.com/luiscorreiaOps/K8G/internal/planner"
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
	var credential, address, modelEndpoint, model string
	var serviceAccountAuth bool
	var oidcOpts oidcFlags
	var lokiEndpoint, prometheusEndpoint, tempoEndpoint, incidentsDB string
	var logLimit, traceLimit int
	var maxPriorIncidentAge, concurrentIncidentWindow time.Duration
	var modelCacheTTL, modelCircuitCooldown time.Duration
	var modelMaxConsecutiveFailures, modelMaxConcurrent int
	var modelAllowNonLoopback bool
	var modelAllowedHosts []string
	var modelTLSTrustFile string
	serve := &cobra.Command{Use: "serve", Short: "Serve authenticated read-only diagnostics on loopback; execution is unavailable", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "serve requires explicit --token-file")
		}
		if (modelEndpoint == "") != (model == "") {
			return fail(2, "serve requires both --model-endpoint and --model, or neither")
		}
		token, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		timeout, _ := time.ParseDuration(cfg.Timeout)
		opts := localapi.Options{Token: token, Timeout: timeout, Version: Version, Collect: collect, LogLimit: logLimit, TraceLimit: traceLimit, MaxPriorIncidentAge: maxPriorIncidentAge, ConcurrentIncidentWindow: concurrentIncidentWindow}
		if modelEndpoint != "" {
			// A --serve process stays up for its own entire lifetime,
			// unlike one `k8g investigate` invocation -- Guarded's
			// cache/circuit-breaker/concurrency-limit state is genuinely
			// shared across every POST /v1/investigate request this
			// process ever answers, not just within one call.
			var advisor planner.Advisor = local.NewGuarded(local.Advisor{Endpoint: modelEndpoint, Model: model, Timeout: 15 * time.Second, AllowNonLoopback: modelAllowNonLoopback, AllowedHosts: modelAllowedHosts, TLSTrustFile: modelTLSTrustFile}, model, modelCacheTTL, modelMaxConsecutiveFailures, modelCircuitCooldown, modelMaxConcurrent)
			opts.Advisor = advisor
		}
		if lokiEndpoint != "" {
			client, err := loki.New(lokiEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			opts.LokiClient = client
		}
		if prometheusEndpoint != "" {
			client, err := prometheus.New(prometheusEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			opts.PrometheusClient = client
		}
		if tempoEndpoint != "" {
			client, err := tempo.New(tempoEndpoint, 15*time.Second)
			if err != nil {
				return fail(2, err.Error())
			}
			opts.TempoClient = client
		}
		if incidentsDB != "" {
			store, err := incidentstore.Open(incidentsDB)
			if err != nil {
				return fail(1, "cannot open incidents database: "+err.Error())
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
		oidcReviewer, err := oidcOpts.reviewer()
		if err != nil {
			return fail(2, err.Error())
		}
		if oidcReviewer != nil {
			reviewers = append(reviewers, oidcReviewer)
		}
		if len(reviewers) > 0 {
			opts.TokenReviewer = oidc.Chain(reviewers...)
		}
		handler, err := localapi.New(opts)
		if err != nil {
			return fail(2, err.Error())
		}
		if err = localapi.Serve(cmd.Context(), address, handler, func(address string) { fmt.Fprintln(errOut, "Authenticated read-only API listening on", address) }); err != nil {
			return fail(1, err.Error())
		}
		return nil
	}}
	serve.Flags().StringVar(&credential, "token-file", "", "Private API token file")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8099", "Literal loopback IP and port")
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, "Also accept any bearer token that is both a real, currently-valid Kubernetes identity (TokenReview) AND independently authorized to read Pods in this process's own namespace (SubjectAccessReview) -- e.g. a caller's own projected ServiceAccount token, instead of only this process's static --token-file secret. Requires this process's own ServiceAccount be granted create on tokenreviews.authentication.k8s.io and subjectaccessreviews.authorization.k8s.io (cluster-scoped; opt-in, not granted by default)")
	serve.Flags().StringVar(&modelEndpoint, "model-endpoint", "", "Explicit loopback model origin, e.g. http://127.0.0.1:8088 -- an operator-time setting (never caller-supplied per request); enables the local A/B advisor for POST /v1/investigate, same fallback behavior as 'k8g investigate --llm choice'")
	serve.Flags().StringVar(&model, "model", "", "Model identifier served by --model-endpoint")
	serve.Flags().DurationVar(&modelCacheTTL, "model-cache-ttl", 0, "Cache the advisor's A/B/ABSTAIN answer for this long per (model, exact prompt text), shared across every request this process answers; 0 disables caching")
	serve.Flags().IntVar(&modelMaxConsecutiveFailures, "model-max-consecutive-failures", 0, "Open a circuit breaker (stop calling the endpoint) after this many consecutive advisor failures; 0 disables the breaker")
	serve.Flags().DurationVar(&modelCircuitCooldown, "model-circuit-cooldown", 30*time.Second, "How long the circuit breaker stays open before allowing another real call through")
	serve.Flags().IntVar(&modelMaxConcurrent, "model-max-concurrent", 0, "Reject (not queue) an advisor call past this many concurrent in-flight calls across all requests this process is answering; 0 leaves concurrency unbounded")
	serve.Flags().BoolVar(&modelAllowNonLoopback, "model-allow-nonloopback", false, "Allow --model-endpoint to be an on-premises HTTPS origin instead of a literal loopback one -- requires --model-allowed-host naming it explicitly")
	serve.Flags().StringArrayVar(&modelAllowedHosts, "model-allowed-host", nil, "Repeatable: an exact host:port --model-endpoint is permitted to be when --model-allow-nonloopback is set; no wildcards")
	serve.Flags().StringVar(&modelTLSTrustFile, "model-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for --model-endpoint instead of the OS trust store; requires --model-allow-nonloopback")
	serve.Flags().StringVar(&lokiEndpoint, "loki-endpoint", "", "Loki base URL -- an operator-time setting (never caller-supplied per request); enables the real concurrent logs probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --loki-endpoint'")
	serve.Flags().IntVar(&logLimit, "log-limit", 50, "Maximum log lines to request from --loki-endpoint")
	serve.Flags().StringVar(&prometheusEndpoint, "prometheus-endpoint", "", "Prometheus base URL -- an operator-time setting (never caller-supplied per request); enables the real concurrent metrics probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --prometheus-endpoint'")
	serve.Flags().StringVar(&tempoEndpoint, "tempo-endpoint", "", "Tempo base URL -- an operator-time setting (never caller-supplied per request); enables the real concurrent traces probe for POST /v1/investigate's {\"adaptive\":true} mode, same as 'k8g investigate --adaptive --tempo-endpoint'")
	serve.Flags().StringVar(&oidcOpts.issuerURL, "oidc-issuer-url", "", "Also accept any bearer token that is a valid OIDC identity token from this issuer (enables real OIDC verification alongside --token-file/--serviceaccount-auth)")
	serve.Flags().StringVar(&oidcOpts.audience, "oidc-audience", "", "Required token audience when --oidc-issuer-url is set")
	serve.Flags().IntVar(&traceLimit, "trace-limit", 20, "Maximum traces to request from --tempo-endpoint")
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
