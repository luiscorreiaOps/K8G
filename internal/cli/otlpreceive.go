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
	"github.com/luiscorreiaOps/K8G/internal/otlpreceive"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// otlpReceiveCommands exposes an OTLP/HTTP logs receiver. A severe record
// for this release's namespace re-runs the read-only collect-analyze-group
// pipeline and persists the result; the record's own text is never read as
// evidence.
func otlpReceiveCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "otlp-receive-token", Short: "Create a new private otlp-receive token file without printing the token",
		Long: `Create the token that protects 'k8g otlp-receive-serve'. A new random
token is written to a JSON file only you can read (mode 0600); the token
itself is never printed.

Pass the file to 'k8g otlp-receive-serve --token-file'. An OpenTelemetry
Collector sends it as a bearer credential, usually through the bearertokenauth
extension, which reads a file holding only the hex value of the "token"
field; the second example below writes it.

An existing file is never overwritten, and the parent directory must
already exist.`,
		Example: `# Create the token file for the OTLP receiver
k8g otlp-receive-token --file ~/.config/k8g-tokens/otlp.token

# Write the bare token, private to you, for the collector's bearertokenauth
(umask 077; jq -r .token ~/.config/k8g-tokens/otlp.token > otlp-token)`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tokenPath == "" {
				return fail(2, "otlp-receive-token requires --file")
			}
			if err := localapi.GenerateToken(tokenPath); err != nil {
				return fail(1, "cannot create token file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private otlp-receive token file %q\n", tokenPath)
			return err
		}}
	token.Flags().StringVar(&tokenPath, "file", "", usageNewAccessFile)

	var credential, address, incidentsDB string
	var allowNonLoopback, serviceAccountAuth bool
	var plain plaintextListen
	serve := &cobra.Command{Use: "otlp-receive-serve", Short: "Receive OTLP/HTTP log and trace exports from an OpenTelemetry Collector and persist an automatically re-collected Incident",
		Long: `Turn severe OTLP exports into K8G incidents. Point an OpenTelemetry
Collector's otlphttp exporter at this server: an export carrying a log
record at severity WARN or above, or a span whose status is ERROR, for a
resource in the served namespace, triggers a fresh read-only scan, and the
incidents it finds are saved to --incidents-db, opened and later resolved.

What it does not do: a record's text and a span's name, status message and
attributes never become a finding, are never stored and are never logged.
An export is an untrusted external signal, so all it may do is make K8G
look at the cluster now; every finding still comes from K8G's own
collection.

Metrics are refused (404 on /v1/metrics). A metric point is not an event:
deciding that one means a failure is a threshold, and a threshold belongs
to rules you can review and replay ('k8g scan --local-rules', 'k8g slo'),
not to an endpoint that would define it silently.

Requests need "Authorization: Bearer <token>" with the token from
'k8g otlp-receive-token'. Repeated exports about the same resource are
merged for two minutes whichever signal they came from, a burst runs one
scan at a time, and an export for another namespace, below WARN or without
a failing span is counted and ignored. Both OTLP/HTTP encodings are
accepted, protobuf and JSON.

The receiver listens on loopback unless --allow-nonloopback-bind is set,
which it usually needs because the collector runs elsewhere. Then only the
token protects it, so limit who can reach it with a NetworkPolicy or mesh,
and serve TLS (--tls-cert-file, optionally mutual TLS with
--tls-client-ca-file) or declare plain HTTP with --allow-plaintext-listen
when a mesh or a TLS-terminating proxy encrypts the traffic.

Collector configuration:

  extensions:
    bearertokenauth:
      filename: /etc/otelcol/k8g/token
  exporters:
    otlphttp/k8g:
      logs_endpoint: http://k8g.monitoring.svc:8098/v1/logs
      traces_endpoint: http://k8g.monitoring.svc:8098/v1/traces
      auth:
        authenticator: bearertokenauth`,
		Example: `# Create the token, then receive exports for one namespace
k8g otlp-receive-token --file ~/.config/k8g-tokens/otlp.token
k8g otlp-receive-serve -n shop \
  --token-file ~/.config/k8g-tokens/otlp.token \
  --incidents-db ~/k8g/incidents.db

# In a cluster: listen on all interfaces so the collector can reach it
k8g otlp-receive-serve -n shop --token-file /var/run/k8g/token \
  --incidents-db /data/incidents.db \
  --listen 0.0.0.0:8098 --allow-nonloopback-bind --allow-plaintext-listen

# See what the exports recorded
k8g incidents list --db ~/k8g/incidents.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "otlp-receive-serve requires explicit --token-file")
			}
			if incidentsDB == "" {
				return fail(2, "otlp-receive-serve requires --incidents-db: a background receiver with nothing synchronously watching it must persist what it finds")
			}
			tok, err := localapi.LoadToken(credential)
			if err != nil {
				return fail(2, err.Error())
			}
			store, err := incidentstore.Open(incidentsDB)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			timeout, _ := time.ParseDuration(cfg.Timeout)
			log := logFor(cmd, "otlp-receive")
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback); err != nil {
				return err
			}
			opts := otlpreceive.Options{
				Logger:    log,
				Token:     tok,
				Namespace: cfg.Namespace,
				Timeout:   timeout,
				Collect:   collect,
				Store:     store,
				Notify: func(accepted int, err error) {
					if err != nil {
						log.Errorf("%d exported resource(s) accepted, collection failed: %s", accepted, err)
						return
					}
					log.Infof("%d exported resource(s) accepted and persisted", accepted)
				},
			}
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
			handler, err := otlpreceive.New(opts)
			if err != nil {
				return fail(2, err.Error())
			}
			return runLogged(cmd, log, "otlp-receive-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", serviceAccountAuth, "")), logx.F("incidents db", incidentsDB), plain.tlsField()}, func() error {
				tlsConfig := plain.tlsConfig()
				if err := otlpreceive.Serve(cmd.Context(), address, handler, allowNonLoopback, tlsConfig, func(a string) { log.Infof("Authenticated OTLP logs receiver listening on %s%s", a, otlpreceive.Path) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g otlp-receive-token' (required)")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", usageReceiverDB)
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8098", usageListenOrNonLoop)
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen, so the collector can reach it; then only the token protects it")
	plain.register(serve)
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, usageServiceAccountAuth)

	var healthAddress, healthToken, healthTLSTrustFile, healthTLSServerName string
	health := &cobra.Command{Use: "otlp-receive-health", Short: "Check the OTLP receiver is listening and accepting authenticated exports",
		Long: `Check that a running 'k8g otlp-receive-serve' answers: export an empty
batch with its token and exit 0 if the server accepted it.

An empty batch carries no records, so nothing is collected and nothing is
persisted; what it proves is that the listener is up and the token is
accepted. Nothing is printed on success; exit code 3 means the server did
not answer. The address must be loopback, so run it on the same host or in
the same Pod, which is also where the chart's readiness probe runs it.
For a receiver started with --tls-cert-file, pass --tls-trust-file and
--tls-server-name.`,
		Example: `# Check the receiver on its default address
k8g otlp-receive-health --token-file ~/.config/k8g-tokens/otlp.token

# Check a receiver that serves TLS on another port
k8g otlp-receive-health --address 127.0.0.1:9098 --token-file /var/run/k8g/token \
  --tls-trust-file ca.crt --tls-server-name k8g-otlp.monitoring.svc`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if healthToken == "" {
				return fail(2, "otlp-receive-health requires --token-file")
			}
			tok, err := localapi.LoadToken(healthToken)
			if err != nil {
				return fail(2, err.Error())
			}
			if err := otlpreceive.Health(cmd.Context(), healthAddress, tok, healthTLSTrustFile, healthTLSServerName); err != nil {
				return fail(3, "OTLP receiver health check failed: "+healthCause(err))
			}
			return nil
		}}
	health.Flags().StringVar(&healthAddress, "address", "127.0.0.1:8098", "Loopback IP and port of the running 'k8g otlp-receive-serve'")
	health.Flags().StringVar(&healthToken, "token-file", "", "Token file from 'k8g otlp-receive-token' (required)")
	health.Flags().StringVar(&healthTLSTrustFile, "tls-trust-file", "", usageHealthTLSTrust)
	health.Flags().StringVar(&healthTLSServerName, "tls-server-name", "", usageHealthTLSName)
	return []*cobra.Command{token, serve, health}
}
