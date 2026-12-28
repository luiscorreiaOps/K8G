package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/alertwebhook"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/k8sauth"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// alertmanagerWebhookCommands exposes a receiver for Alertmanager's
// webhook_config payload. A firing alert for this release's namespace
// re-runs the read-only collect-analyze-group pipeline of "k8g incidents"
// and persists the result; it never starts an LLM investigation.
func alertmanagerWebhookCommands(out, errOut io.Writer, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), connectForAuth func() (*rest.Config, string, error)) []*cobra.Command {
	var tokenPath string
	token := &cobra.Command{Use: "alertmanager-webhook-token", Short: "Create a new private alertmanager-webhook token file without printing the token",
		Long: `Create the token that protects 'k8g alertmanager-webhook-serve'. A new
random token is written to a JSON file only you can read (mode 0600); the
token itself is never printed.

Pass the file to 'k8g alertmanager-webhook-serve --token-file'. Alertmanager
sends the token as a bearer credential from its own credentials file, which
must hold only the hex value of the "token" field; the second example
below writes it, and 'k8g alertmanager-webhook-serve --help' shows the
Alertmanager configuration.

An existing file is never overwritten, and the parent directory must
already exist.`,
		Example: `# Create the token file for the Alertmanager receiver
k8g alertmanager-webhook-token --file ~/.config/k8g-tokens/alertmanager.token

# Write the bare token, private to you, for Alertmanager's credentials_file
(umask 077; jq -r .token ~/.config/k8g-tokens/alertmanager.token > am-token)`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if tokenPath == "" {
				return fail(2, "alertmanager-webhook-token requires --file")
			}
			if err := localapi.GenerateToken(tokenPath); err != nil {
				return fail(1, "cannot create token file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private alertmanager-webhook token file %q\n", tokenPath)
			return err
		}}
	token.Flags().StringVar(&tokenPath, "file", "", usageNewAccessFile)
	var credential, address, incidentsDB string
	var allowNonLoopback, serviceAccountAuth bool
	var plain plaintextListen
	serve := &cobra.Command{Use: "alertmanager-webhook-serve", Short: "Receive Alertmanager's webhook_config payload and persist an automatically re-collected Incident per firing alert",
		Long: `Turn Alertmanager alerts into K8G incidents. Point an Alertmanager webhook
receiver at /alertmanager-webhook: each firing or resolved alert for the
served namespace triggers a fresh read-only scan, and the incidents it
finds are saved to --incidents-db, opened and later resolved.

Use it to record K8G's evidence at the moment Alertmanager sees a problem.
Read the results with 'k8g incidents list' or the console. No AI
investigation is started. Only each alert's status, namespace label and
fingerprint are read; annotations are never read or stored. Alerts
labeled with another namespace are ignored.

Requests need "Authorization: Bearer <token>" with the token from
'k8g alertmanager-webhook-token'. Repeated deliveries of an unchanged alert
are merged, a burst of alerts runs one scan at a time, and a scan cut short
by a restart resumes on the next start.

The receiver listens on loopback unless --allow-nonloopback-bind is set,
which it usually needs because Alertmanager runs elsewhere. Then only the
token protects it, so limit who can reach it with a NetworkPolicy or mesh.
Plain HTTP on such an address also needs --allow-plaintext-listen: declare
it when a mesh or a TLS-terminating proxy encrypts the traffic.

Alertmanager configuration (the credentials file holds only the token):

  receivers:
  - name: k8g
    webhook_configs:
    - url: http://k8g.monitoring.svc:8096/alertmanager-webhook
      http_config:
        authorization:
          credentials_file: /etc/alertmanager/k8g/token`,
		Example: `# Create the token, then receive alerts for one namespace
k8g alertmanager-webhook-token --file ~/.config/k8g-tokens/alertmanager.token
k8g alertmanager-webhook-serve -n shop \
  --token-file ~/.config/k8g-tokens/alertmanager.token \
  --incidents-db ~/k8g/incidents.db

# In a cluster: listen on all interfaces so Alertmanager can reach it
k8g alertmanager-webhook-serve -n shop --token-file /var/run/k8g/token \
  --incidents-db /data/incidents.db \
  --listen 0.0.0.0:8096 --allow-nonloopback-bind --allow-plaintext-listen

# See what the alerts recorded
k8g incidents list --db ~/k8g/incidents.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if credential == "" {
				return fail(2, "alertmanager-webhook-serve requires explicit --token-file")
			}
			if incidentsDB == "" {
				return fail(2, "alertmanager-webhook-serve requires --incidents-db: a background receiver with nothing synchronously watching it must persist what it finds")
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
			log := logFor(cmd, "alertmanager-webhook")
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback); err != nil {
				return err
			}
			opts := alertwebhook.Options{
				Logger:    log,
				Token:     tok,
				Namespace: cfg.Namespace,
				Timeout:   timeout,
				Collect:   collect,
				Store:     store,
				Notify: func(accepted int, err error) {
					if err != nil {
						log.Errorf("%d alert(s) accepted, investigation failed: %s", accepted, err)
						return
					}
					log.Infof("%d alert(s) accepted and persisted", accepted)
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
			handler, err := alertwebhook.New(opts)
			if err != nil {
				return fail(2, err.Error())
			}
			if err := handler.Resume(cmd.Context()); err != nil {
				return fail(1, "cannot resume a pending investigation left by a prior run: "+err.Error())
			}
			return runLogged(cmd, log, "alertmanager-webhook-serve", []logx.Field{logx.F("listen", address), plain.tlsField(), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", serviceAccountAuth, "")), logx.F("incidents db", incidentsDB)}, func() error {
				if err := alertwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, plain.tlsConfig(), func(a string) { log.Infof("Authenticated Alertmanager webhook receiver listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "token-file", "", "Token file from 'k8g alertmanager-webhook-token' (required)")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", usageReceiverDB)
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8096", usageListenOrNonLoop)
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen, so Alertmanager can reach it; then only the token protects it")
	plain.register(serve)
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, usageServiceAccountAuth)
	return []*cobra.Command{token, serve}
}
