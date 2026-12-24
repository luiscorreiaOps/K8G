package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/k8sauth"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/metrics"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func analyzeWithIncidents(b domain.Bundle) domain.Report {
	r := analyzers.Analyze(b)
	r.Incidents = incidents.Group(r)
	return r
}

func metricsCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "metrics-token", Short: "Create a new private metrics endpoint token file (plus a raw sibling for ServiceMonitor bearerTokenSecret) without printing the token",
		Long: `Create the token that protects 'k8g metrics-serve'. A new random token is
written to a JSON file only you can read (mode 0600), plus a sibling
"<file>.raw" holding only the token, for scrapers that cannot read JSON
such as a Prometheus Operator ServiceMonitor bearerTokenSecret. The token
is never printed.

Pass the JSON file (not the .raw one) to 'k8g metrics-serve' and 'k8g
metrics-health' with their --token-file flag. Neither file is ever
overwritten, and the parent directory must already exist.`,
		Example: `# Create metrics.token and metrics.token.raw in this directory
k8g metrics-token --file ./metrics.token

# Store both in a Secret for the server and its ServiceMonitor
kubectl -n monitoring create secret generic k8g-metrics-token \
  --from-file=token=metrics.token --from-file=token.raw=metrics.token.raw`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tokenPath == "" {
				return fail(2, "metrics-token requires --file")
			}
			if err := localapi.GenerateTokenRaw(tokenPath); err != nil {
				return fail(1, "cannot create token file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private metrics token files %q and %q\n", tokenPath, tokenPath+".raw")
			return err
		}}
	token.Flags().StringVar(&tokenPath, "file", "", "Path of the new token file (required); must not exist, created 0600 with a .raw sibling")
	var credential, address string
	var allowNonLoopback, serviceAccountAuth bool
	var tlsCertFile, tlsKeyFile, tlsClientCAFile string
	var refreshInterval time.Duration
	var plain plaintextListen
	serve := &cobra.Command{Use: "metrics-serve", Short: "Serve authenticated Prometheus-format /metrics on loopback",
		Long: `Expose K8G's scan results as Prometheus metrics at /metrics: findings by
severity and rule, incidents, scan coverage and duration, and build info.
Scrape it with Prometheus to alert on cluster problems and to feed the K8G
Grafana dashboard.

Every scrape must send "Authorization: Bearer <token>" with the token from
'k8g metrics-token' (or a Kubernetes token, with --serviceaccount-auth).
Check a running server with 'k8g metrics-health'.

Results are cached. The first scrape scans the cluster; later scrapes get
the cached result at once, and a scrape that finds the cache older than
the --refresh-interval starts a new scan in the background. The cluster
scope comes from the global -n/-A flags.

The server listens on loopback unless --allow-nonloopback-bind is set.
Then only authentication protects it, so serve TLS (--tls-cert-file,
optionally mutual TLS with --tls-client-ca-file) or put it behind a mesh
and a NetworkPolicy. Plain HTTP on such an address is refused unless you
declare that the mesh or a proxy encrypts the traffic, with
--allow-plaintext-listen (or serve.plaintextListen in --config).

See docs/grafana.md.`,
		Example: `# Create a token and serve metrics for one namespace
k8g metrics-token --file ~/.config/k8g-tokens/metrics.token
k8g metrics-serve --token-file ~/.config/k8g-tokens/metrics.token -n shop

# Check that a scrape works
k8g metrics-health --token-file ~/.config/k8g-tokens/metrics.token

# In a cluster: serve every namespace over TLS to Prometheus
k8g metrics-serve --token-file /var/run/k8g/token -A \
  --listen 0.0.0.0:8098 --allow-nonloopback-bind \
  --tls-cert-file /certs/tls.crt --tls-key-file /certs/tls.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "metrics-serve requires explicit --token-file")
			}
			tok, err := localapi.LoadToken(credential)
			if err != nil {
				return fail(2, err.Error())
			}
			timeout, _ := time.ParseDuration(cfg.Timeout)
			opts := metrics.Options{Token: tok, Timeout: timeout, Collect: collect, Analyze: analyzeWithIncidents, RefreshInterval: refreshInterval, Version: Version}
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
				opts.TokenReviewer = verifier.Verify
			}
			log := logFor(cmd, "metrics")
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback, tlsCertFile != "" || tlsKeyFile != ""); err != nil {
				return err
			}
			opts.Logger = log
			handler, err := metrics.New(opts)
			if err != nil {
				return fail(2, err.Error())
			}
			tlsConfig := servetls.Config{CertFile: tlsCertFile, KeyFile: tlsKeyFile, ClientCAFile: tlsClientCAFile}
			return runLogged(cmd, log, "metrics-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("refresh interval", refreshInterval), logx.F("auth", authSummary("token-file", serviceAccountAuth, "")), logx.F("tls", tlsSummary(tlsCertFile, tlsClientCAFile))}, func() error {
				if err := metrics.Serve(cmd.Context(), address, handler, allowNonLoopback, tlsConfig, func(a string) { log.Infof("Authenticated Prometheus metrics listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g metrics-token' (required)")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8098", usageListenOrNonLoop)
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen; then only authentication protects the server")
	plain.register(serve, true)
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, usageServiceAccountAuth)
	serve.Flags().StringVar(&tlsCertFile, "tls-cert-file", "", usageTLSCert)
	serve.Flags().StringVar(&tlsKeyFile, "tls-key-file", "", usageTLSKey)
	serve.Flags().StringVar(&tlsClientCAFile, "tls-client-ca-file", "", usageTLSClientCA)
	serve.Flags().DurationVar(&refreshInterval, "refresh-interval", 0, "Age at which cached metrics are refreshed in the background; 0 means 15s")
	var healthToken, healthAddress, healthTLSTrustFile, healthTLSServerName string
	health := &cobra.Command{Use: "metrics-health", Short: "Check the authenticated loopback metrics endpoint without printing credentials",
		Long: `Check that a running 'k8g metrics-serve' answers: scrape /metrics once
with the token from --token-file and exit 0 if it succeeds.

Nothing is printed on success, and the token is never printed. Exit code 3
means the scrape failed. The address must be loopback, so run it on the
same host or in the same Pod. For a server started with --tls-cert-file,
pass --tls-trust-file and --tls-server-name.`,
		Example: `# Check the metrics endpoint on its default address
k8g metrics-health --token-file ~/.config/k8g-tokens/metrics.token

# Check a server that serves TLS
k8g metrics-health --token-file /var/run/k8g/token \
  --tls-trust-file /certs/ca.crt --tls-server-name k8g.monitoring.svc`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if healthToken == "" {
				return fail(2, "metrics-health requires --token-file")
			}
			tok, err := localapi.LoadToken(healthToken)
			if err != nil {
				return fail(2, err.Error())
			}
			if err = metrics.Health(cmd.Context(), healthAddress, tok, healthTLSTrustFile, healthTLSServerName); err != nil {
				return fail(3, "metrics health check failed: "+healthCause(err))
			}
			return nil
		}}
	health.Flags().StringVar(&healthToken, "token-file", "", "Token file the server was started with (required)")
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8098", "Loopback IP and port of the running 'k8g metrics-serve'")
	health.Flags().StringVar(&healthTLSTrustFile, "tls-trust-file", "", usageHealthTLSTrust)
	health.Flags().StringVar(&healthTLSServerName, "tls-server-name", "", usageHealthTLSName)
	return []*cobra.Command{token, serve, health}
}
