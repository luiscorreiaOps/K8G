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
	token := &cobra.Command{Use: "alertmanager-webhook-token", Short: "Create a new private alertmanager-webhook token file without printing the token", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if tokenPath == "" {
			return fail(2, "alertmanager-webhook-token requires --file")
		}
		if err := localapi.GenerateToken(tokenPath); err != nil {
			return fail(1, "cannot create token file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private alertmanager-webhook token file %q\n", tokenPath)
		return err
	}}
	token.Flags().StringVar(&tokenPath, "file", "", "New token JSON file (0600), never overwritten")
	var credential, address, incidentsDB string
	var allowNonLoopback, serviceAccountAuth bool
	serve := &cobra.Command{Use: "alertmanager-webhook-serve", Short: "Receive Alertmanager's webhook_config payload and persist an automatically re-collected Incident per firing alert", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return runLogged(cmd, log, "alertmanager-webhook-serve", []logx.Field{logx.F("listen", address), namespaceField(cmd, cfg.Namespace), logx.F("timeout", cfg.Timeout), logx.F("auth", authSummary("token-file", serviceAccountAuth, "")), logx.F("incidents db", incidentsDB)}, func() error {
			if err := alertwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, func(a string) { log.Infof("Authenticated Alertmanager webhook receiver listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&credential, "token-file", "", "Private alertmanager-webhook token file")
	serve.Flags().StringVar(&incidentsDB, "incidents-db", "", "SQLite incidents database to persist automatically re-collected Incidents into")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8096", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; only the auth check protects it then, not unreachability -- use with a service mesh sidecar, your own NetworkPolicy, or an explicitly routable listenAddress so Alertmanager (virtually never in the same Pod) can actually reach it")
	serve.Flags().BoolVar(&serviceAccountAuth, "serviceaccount-auth", false, "Also accept any bearer token that is both a real, currently-valid Kubernetes identity (TokenReview) AND independently authorized to read Pods in this process's own namespace (SubjectAccessReview), instead of only this process's static --token-file secret")
	return []*cobra.Command{token, serve}
}
